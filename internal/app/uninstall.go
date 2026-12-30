package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/maintenance"
)

func runUninstall(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora uninstall", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("path", ".", "Explicit project context / 项目上下文")
	home := flags.String("home", "", "Tenetora home / 机器安装目录")
	useJSON := flags.Bool("json", false, "JSON output / JSON 输出")
	purge := flags.Bool("purge", false, "Preview removal of the managed home / 预览移除受管目录")
	includeHost := flags.Bool("include-host-integrations", false, "Include host integrations / 包括宿主集成")
	cache := flags.Bool("cache", false, "Project cache / 项目缓存")
	dryRun := flags.Bool("dry-run", false, "Preview changes / 预览变更")
	apply := flags.Bool("apply", false, "Apply a plan / 执行计划")
	yes := flags.Bool("yes", false, "Confirm changes / 确认执行")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintln(stdout, "tenetora uninstall [--home <directory>] [--path <project>] [--purge] [--include-host-integrations] [--dry-run | --apply --yes] [--json]")
		if err != nil {
			return 1
		}
		return 0
	}
	fail := func(message string, code int) int {
		if *useJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]string{"status": "blocked", "error": message})
		} else {
			fmt.Fprintln(stderr, message)
		}
		return code
	}
	if err != nil || flags.NArg() != 0 || *cache || (*apply && (*dryRun || !*yes)) {
		return fail(localized(lang, "Invalid uninstall arguments. See uninstall --help.", "卸载参数无效。请查看 uninstall --help。"), 2)
	}
	options, err := environmentOptions(environmentFlags{root: *root})
	homes := options.Homes
	if err == nil && *home != "" {
		homes.RuntimeHome, err = installregistry.NormalizePath(*home, homes.UserHome)
		if os.Getenv("TENETORA_REGISTRY_HOME") == "" {
			homes.RegistryHome = homes.RuntimeHome
		}
	}
	if err != nil {
		return fail(localized(lang, "Cannot select the runtime home.", "无法安全定位机器安装目录。"), 1)
	}
	explicitProject := false
	flags.Visit(func(option *flag.Flag) {
		explicitProject = explicitProject || option.Name == "path"
	})
	if !explicitProject {
		if current, err := installregistry.NormalizePath(options.Root, homes.UserHome); err == nil && installregistry.IsReservedProjectRoot(current, homes) {
			options.Root = ""
		}
	}
	request := maintenance.UninstallOptions{
		Homes: homes, Project: options.Root, Purge: *purge, IncludeHostIntegrations: *includeHost, Environment: options.Environment,
	}
	if *apply {
		if _, err := recoverRuntimeHint(ctx, homes); err != nil {
			return fail(err.Error(), 1)
		}
		return applyUninstall(ctx, request, lang, *useJSON, stdout, stderr)
	}
	plan, err := maintenance.InspectUninstall(ctx, request)
	if err != nil {
		if environmentstatus.IsSDKQueryRecoveryRequired(err) {
			return environmentQueryFailure(stdout, stderr, *useJSON, err)
		}
		return fail(localized(lang, "Could not safely inspect uninstall inputs.", "无法安全核验卸载对象。"), 1)
	}
	if *useJSON {
		if json.NewEncoder(stdout).Encode(plan) != nil {
			return 1
		}
	} else {
		fmt.Fprintln(stdout, localized(lang, "Uninstall preview", "卸载预览"), strconv.QuoteToGraphic(plan.Home))
		for _, file := range plan.Remove {
			fmt.Fprintln(stdout, localized(lang, "Removal candidate", "待移除对象"), strconv.QuoteToGraphic(file))
		}
		for _, blocker := range plan.Blockers {
			fmt.Fprintln(stdout, localized(lang, "Requires review", "待复核"), blocker)
		}
	}
	if plan.Status == "blocked" {
		return 1
	}
	return 0
}

func applyUninstall(ctx context.Context, request maintenance.UninstallOptions, lang string, useJSON bool, stdout, stderr io.Writer) int {
	ctx, closeSource, guardErr := maintenance.WithWindowsUninstallHandoff(ctx, request)
	if guardErr != nil {
		return setupRuntimeError(stdout, stderr, useJSON, guardErr)
	}
	result, err := maintenance.ApplyUninstall(ctx, request)
	sourceErr := releaseUninstallSource(&result, closeSource)
	handoffReady := maintenance.UninstallHandoffReady(err) && sourceErr == nil
	err = errors.Join(err, sourceErr)
	if useJSON {
		payload := struct {
			maintenance.UninstallResult
			Error string `json:"error,omitempty"`
		}{UninstallResult: result}
		if err != nil && !handoffReady {
			payload.Error = err.Error()
		}
		if encodeErr := json.NewEncoder(stdout).Encode(payload); encodeErr != nil {
			return 1
		}
	} else {
		for _, file := range result.Removed {
			fmt.Fprintln(stdout, localized(lang, "Removed", "已移除"), strconv.QuoteToGraphic(file))
		}
		for _, tool := range result.DetachedTools {
			fmt.Fprintln(stdout, localized(lang, "Detached host", "已解除宿主集成"), tool)
		}
		for _, name := range result.RestoredHooks {
			fmt.Fprintln(stdout, localized(lang, "Restored Git Hook", "已恢复 Git Hook"), name)
		}
		if result.RecoveryRequired && !handoffReady {
			fmt.Fprintln(stderr, localized(lang, "Recovery is required. Use the same verified Go candidate and home to repeat the confirmed uninstall.", "卸载需要恢复。请使用同一已校验的 Go 候选，对同一安装目录重试已确认的卸载命令。"), result.RecoveryPath)
		}
		if handoffReady {
			fmt.Fprintln(stdout, localized(lang, "Uninstall is continuing after this process exits.", "当前进程退出后，卸载将由已确认的独立进程继续执行。"))
		} else if err != nil {
			fmt.Fprintln(stderr, localized(lang, "Uninstall failed.", "卸载失败。"), err)
		} else {
			fmt.Fprintln(stdout, localized(lang, "Uninstall", "卸载"), result.Status)
		}
	}
	if err != nil {
		return 1
	}
	return 0
}

func releaseUninstallSource(result *maintenance.UninstallResult, closeSource func() error) error {
	err := closeSource()
	if err != nil {
		result.Status = "partial"
		result.RecoveryRequired = true
		if result.RecoveryPath == "" && result.Home != "" {
			result.RecoveryPath = filepath.Join(filepath.Dir(result.Home), installcoord.RuntimeUninstallControl(result.Home))
		}
	}
	return err
}

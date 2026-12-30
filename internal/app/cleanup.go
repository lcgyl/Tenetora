package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/maintenance"
)

func runCleanup(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora cleanup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("path", ".", "Project directory / 项目目录")
	useJSON := flags.Bool("json", false, "JSON output / JSON 输出")
	cache := flags.Bool("cache", false, "Project cache inventory / 项目缓存盘点")
	home := flags.String("home", "", "Tenetora home / 机器安装目录")
	dryRun := flags.Bool("dry-run", false, "Preview changes / 预览变更")
	apply := flags.Bool("apply", false, "Apply the plan / 执行计划")
	yes := flags.Bool("yes", false, "Confirm changes / 确认执行")
	purge := flags.Bool("purge", false, "Uninstall only / 仅用于卸载")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, err := fmt.Fprintln(stdout, "tenetora cleanup [--home <dir>] [--dry-run | --apply --yes] [--json]\ntenetora cleanup --cache [--path <project>] [--dry-run] [--json]")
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
	if err != nil || flags.NArg() != 0 {
		return fail(localized(lang, "Invalid cleanup arguments. See cleanup --help.", "清理参数无效。请查看 cleanup --help。"), 2)
	}
	if *dryRun && *apply {
		return fail(localized(lang, "--dry-run cannot be combined with --apply.", "--dry-run 与 --apply 互斥。"), 2)
	}
	hasHome := false
	flags.Visit(func(value *flag.Flag) { hasHome = hasHome || value.Name == "home" })
	if !*cache {
		if *purge || (*apply && !*yes) {
			return fail(localized(lang, "Cleanup apply requires --yes. Use purge with uninstall.", "执行清理需要 --yes。purge 仅用于卸载。"), 2)
		}
		homes, err := installationHomes()
		if err == nil && hasHome {
			homes.RuntimeHome, err = installregistry.NormalizePath(*home, homes.UserHome)
		}
		if err != nil {
			return fail(localized(lang, "Cannot select the runtime home.", "无法安全定位机器安装目录。"), 1)
		}
		if *apply {
			return applyReleaseCleanup(ctx, homes, lang, *useJSON, stdout, stderr)
		}
		plan, err := maintenance.InspectReleases(ctx, homes.RuntimeHome)
		if err != nil {
			if errors.Is(err, maintenance.ErrPendingRuntimeRemoval) {
				return fail(localized(lang, "Finish the pending uninstall or purge before cleaning releases.", "请先完成待恢复的卸载或 purge，再清理发布包。"), 1)
			}
			return fail(localized(lang, "Could not verify the native release store.", "无法核验原生发布包存储。"), 1)
		}
		if *useJSON {
			if json.NewEncoder(stdout).Encode(plan) != nil {
				return 1
			}
			return 0
		}
		var message strings.Builder
		fmt.Fprintln(&message, localized(lang, "Machine release cleanup preview", "机器发布包清理预览"), strconv.QuoteToGraphic(plan.Home))
		for _, location := range plan.Keep {
			fmt.Fprintln(&message, localized(lang, "Keep", "保留"), strconv.QuoteToGraphic(location))
		}
		for _, location := range plan.Remove {
			fmt.Fprintln(&message, localized(lang, "Would remove", "候选删除"), strconv.QuoteToGraphic(location))
		}
		if _, err := io.WriteString(stdout, message.String()); err != nil {
			return 1
		}
		return 0
	}
	if *apply || *purge || hasHome {
		return fail(localized(lang, "Project cache inventory is read-only. Use it without --apply, --purge or --home.", "项目缓存盘点为只读。请去掉 --apply、--purge 和 --home。"), 2)
	}
	homes, err := installationHomes()
	if err == nil {
		*root, err = installregistry.CanonicalProjectPath(*root, homes)
	}
	if err != nil {
		return fail(localized(lang, "Cannot select a safe project and runtime home.", "无法安全定位项目和机器安装目录。"), 1)
	}
	plan, err := maintenance.InspectCache(ctx, *root, homes.RuntimeHome, time.Now())
	if err != nil {
		return fail(localized(lang, "Could not safely inspect project cache.", "无法安全盘点项目缓存。"), 1)
	}
	if *useJSON {
		if json.NewEncoder(stdout).Encode(plan) != nil {
			return 1
		}
		return 0
	}
	var message strings.Builder
	fmt.Fprintln(&message, localized(lang, "Project cache inventory (read-only)", "项目缓存盘点（只读）"))
	for _, entry := range plan.Entries {
		size := localized(lang, "bytes", "字节")
		if !entry.Complete {
			size = localized(lang, "bytes (incomplete scan)", "字节（扫描不完整）")
		}
		fmt.Fprintf(&message, "%s: %d %s, %s\n", strconv.QuoteToGraphic(entry.Path), entry.LogicalBytes, size, strings.Join(entry.KeepReasons, ", "))
	}
	for _, candidate := range plan.Candidates {
		fmt.Fprintln(&message, localized(lang, "Review candidate", "待复核候选"), strconv.QuoteToGraphic(candidate.Path))
	}
	if !plan.ReferenceInventoryComplete {
		fmt.Fprintln(&message, localized(lang, "Reference inventory is incomplete.", "引用盘点不完整。"))
	}
	if _, err := io.WriteString(stdout, message.String()); err != nil {
		return 1
	}
	return 0
}

func applyReleaseCleanup(ctx context.Context, homes installregistry.Homes, lang string, useJSON bool, stdout, stderr io.Writer) int {
	result, err := maintenance.ApplyReleases(ctx, homes)
	if useJSON {
		payload := struct {
			maintenance.ReleaseCleanupResult
			Error string `json:"error,omitempty"`
		}{ReleaseCleanupResult: result}
		if err != nil {
			payload.Error = err.Error()
		}
		if encodeErr := json.NewEncoder(stdout).Encode(payload); encodeErr != nil {
			return 1
		}
	} else {
		for _, member := range result.Removed {
			fmt.Fprintln(stdout, localized(lang, "Removed", "已清理"), strconv.QuoteToGraphic(member))
		}
		if result.RecoveryRequired {
			fmt.Fprintln(stderr, localized(lang, "Cleanup recovery is required. Repeat the confirmed command for the same home.", "清理需要恢复。请对同一安装目录重复已确认的命令。"), result.RecoveryPath)
		}
		if err != nil {
			fmt.Fprintln(stderr, localized(lang, "Release cleanup failed.", "发布包清理失败。"), err)
		} else {
			fmt.Fprintln(stdout, localized(lang, "Release cleanup finished.", "发布包清理完成。"))
		}
	}
	if err != nil {
		return 1
	}
	return 0
}

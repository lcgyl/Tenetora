package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/releasefetch"
)

func runInstallPlan(ctx context.Context, command string, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) (exitCode int) {
	flags := flag.NewFlagSet("tenetora "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var options installplan.Options
	var global, project, both, noPrune, jsonOutput, verbose, help bool
	var scope, progress string
	var sourceDir, sourceZIP, sourceSHA, shell string
	var recoveryIndex, recoveryChannel string
	var hintRecovery bool
	var freshPATH bool
	var freshProbe bool
	if command == "install" {
		flags.StringVar(&sourceDir, "source-dir", "", "Verified native bundle for a fresh machine installation")
		flags.StringVar(&sourceZIP, "zip-file", "", "Verified local native ZIP for a fresh machine installation")
		flags.StringVar(&sourceSHA, "sha256", "", "Expected native manifest SHA256")
		flags.StringVar(&shell, "shell", "", "Shell selected for fresh user PATH configuration")
		flags.BoolVar(&freshPATH, "configure-path", false, "Configure user PATH in the fresh installation")
		flags.BoolVar(&freshProbe, "fresh-machine-probe", false, "Check bootstrap dispatch without writes")
		flags.StringVar(&recoveryIndex, "fresh-recovery-index", "", "Index for an interrupted online installation")
		flags.StringVar(&recoveryChannel, "fresh-recovery-channel", "", "Channel of an interrupted online installation")
	}
	flags.StringVar(&options.Root, "path", ".", "Project directory / 项目目录")
	flags.StringVar(&options.Root, "p", ".", "Project directory / 项目目录")
	flags.StringVar(&options.Tools, "tools", "auto", "auto, all or comma-separated tools / 工具")
	flags.StringVar(&options.Tools, "t", "auto", "Tools / 工具")
	flags.StringVar(&options.Mode, "mode", "auto", "auto|copy|symlink")
	flags.StringVar(&options.Mode, "m", "auto", "auto|copy|symlink")
	flags.BoolVar(&options.Force, "force", false, "Plan conflicting-install replacement / 计划处理冲突安装")
	flags.BoolVar(&options.Force, "f", false, "Force request / 请求替换")
	flags.BoolVar(&options.DryRun, "dry-run", command == "preflight", "Read-only installation plan / 只读安装计划")
	flags.BoolVar(&jsonOutput, "json", false, "JSON output / JSON输出")
	flags.BoolVar(&jsonOutput, "j", false, "JSON output / JSON输出")
	flags.BoolVar(&global, "global", false, "Global scope / 全局范围")
	flags.BoolVar(&global, "g", false, "Global scope / 全局范围")
	flags.BoolVar(&project, "in-project", false, "Project scope / 项目范围")
	flags.BoolVar(&project, "i", false, "Project scope / 项目范围")
	flags.BoolVar(&both, "both", false, "Both scopes / 两个范围")
	flags.BoolVar(&both, "b", false, "Both scopes / 两个范围")
	flags.StringVar(&scope, "scope", "", "global|project|both")
	flags.StringVar(&scope, "s", "", "global|project|both")
	flags.BoolVar(&options.AllowSkillsOnly, "allow-skills-only", false, "Accept capability fallback / 接受能力降级")
	flags.BoolVar(&options.RequireFull, "require-full", false, "Require maximum capability / 要求完整能力")
	flags.BoolVar(&options.TakeoverLegacy, "takeover-legacy", false, "Explicitly take over a verified legacy Tenetora home / 显式接管已核验的旧版 Tenetora 目录")
	flags.BoolVar(&options.PruneShadowed, "prune-shadowed", false, "Plan managed shadow removal / 计划处理受管遮蔽来源")
	flags.BoolVar(&noPrune, "no-prune-shadowed", false, "Keep shadow sources / 保留遮蔽来源")
	flags.StringVar(&options.CodexHooks, "codex-hooks", "auto", "auto|native|project|off")
	flags.BoolVar(&options.AllowTrackedCodexHooks, "allow-tracked-codex-hooks", false, "Allow tracked project hook update in plan / 计划允许更新已跟踪的项目Hook")
	flags.StringVar(&progress, "progress", "auto", "auto|always|never")
	noProgress := flags.Bool("no-progress", false, "Disable dynamic progress / 禁用动态进度")
	flags.BoolVar(&verbose, "verbose", false, "Detailed plan / 详细计划")
	flags.BoolVar(&help, "help", false, "Help / 帮助")
	fail := func(err error) int {
		if environmentstatus.IsSDKQueryRecoveryRequired(err) {
			if jsonOutput || slices.Contains(args, "--json") || slices.Contains(args, "-j") {
				_ = json.NewEncoder(stdout).Encode(map[string]any{"format": installplan.Format, "status": "error", "error": inputguard.RedactOutput(err.Error()), "query_status": environmentstatus.QueryRecoveryRequired, "recovery_required": true, "retained_query_scene": environmentstatus.RetainedSDKQueryScene(err), "operation_committed": false, "committed": false, "durable": false, "read_only": !hintRecovery, "authorization_eligible": false})
			} else {
				fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
			}
			return 1
		}
		if jsonOutput || slices.Contains(args, "--json") || slices.Contains(args, "-j") {
			if json.NewEncoder(stdout).Encode(map[string]any{"format": installplan.Format, "status": "error", "error": inputguard.RedactOutput(err.Error()), "read_only": !hintRecovery, "authorization_eligible": false}) != nil {
				return 1
			}
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		if errors.Is(err, installcoord.ErrPendingMaintenance) {
			return 1
		}
		return 2
	}
	if err := flags.Parse(args); err != nil {
		return fail(err)
	}
	if help {
		message := localized(lang, "Read-only installation plan; no installation surfaces are written.", "只读安装计划；不写入安装面。")
		if command != "preflight" {
			message = localized(lang, "Use --dry-run for a read-only plan. Supported single-surface commands accept --mode auto|copy|symlink. Machine execution supports agents and project lifecycle skills for Codex, Claude and ZCode in copy mode. Default update can retain their existing copy layouts. Current project governance can be verified and kept. --takeover-legacy is an explicit, verified legacy-home migration and does not adopt unknown files.", "使用 --dry-run 查看只读计划。已支持的单安装面命令接受 --mode auto|copy|symlink。机器级执行支持 agents 和项目级 Codex、Claude、ZCode 生命周期 Skills 的复制模式。默认更新可保留这些已有的复制布局，并核验保留符合当前规范的项目治理。--takeover-legacy 只用于显式接管已核验的旧版目录，不会接管未知文件。")
		}
		_, err := fmt.Fprintf(stdout, "tenetora %s [-p <project>] [-t auto|all|tools] [-g|-i|-b|-s global|project|both] [--dry-run] [--allow-skills-only|--require-full] [--mode auto|copy|symlink] [--json]\n  --lang en|zh\n  --codex-hooks auto|native|project|off\n  --allow-tracked-codex-hooks\n  --progress auto|always|never | --no-progress\n  --verbose\n%s\n", command, message)
		if err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || options.AllowSkillsOnly && options.RequireFull || options.PruneShadowed && noPrune {
		return fail(errors.New("conflicting or unexpected installation-plan arguments"))
	}
	scopes := 0
	if scope != "" {
		scopes++
	}
	if global {
		scopes++
		scope = "global"
	}
	if project {
		scopes++
		scope = "project"
	}
	if both {
		scopes++
		scope = "both"
	}
	if scopes > 1 || scope != "" && scope != "global" && scope != "project" && scope != "both" {
		return fail(errors.New("installation scopes are mutually exclusive and must be global, project or both"))
	}
	if progress != "auto" && progress != "always" && progress != "never" {
		return fail(errors.New("invalid progress policy"))
	}
	if *noProgress {
		progress = "never"
	}
	if command != "preflight" && !options.DryRun && ((command != "install" && command != "update") || options.Mode != "copy" && options.Mode != "auto" && options.Mode != "symlink") {
		return fail(errors.New(localized(lang, "The requested installation action or mode is not implemented at this migration stage; use preflight or --dry-run.", "当前迁移阶段尚未实现所请求的安装动作或模式；请使用 preflight 或 --dry-run。")))
	}
	options.Scope, options.Action, options.Version, options.Now = scope, command, buildinfo.Version, time.Now().UTC()
	options.Existing = command == "update"
	homes, err := installationHomes()
	if err != nil {
		return fail(err)
	}
	options.Homes = homes
	options.Root, err = expandSelectedDirectory(options.Root)
	if err != nil {
		return fail(err)
	}
	options.Environment = map[string]string{}
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			options.Environment[key] = value
		}
	}
	writing := (command == "install" || command == "update") && !options.DryRun
	if writing {
		hintRecovery, err = recoverRuntimeHint(ctx, homes)
		if err != nil {
			return fail(err)
		}
	}
	if !writing {
		if err := installcoord.CheckMaintenance(ctx, homes.RuntimeHome); err != nil {
			return fail(err)
		}
	}
	if recoveryIndex != "" || recoveryChannel != "" {
		if recoveryIndex == "" || recoveryChannel == "" || freshProbe || !writing ||
			(sourceDir == "") == (sourceZIP == "") || sourceSHA == "" || shell != "" && !freshPATH {
			return fail(errors.New("fresh installation recovery requires the verified bootstrap source, release index and channel"))
		}
		resume, err := installmachine.ObserveReservedUpgrade(ctx, homes.RuntimeHome)
		if err != nil || resume == nil || !resume.Identity.Fresh {
			result := installmachine.Result{Format: installmachine.Format, Action: "install", Status: "BLOCKED", RecoveryRequired: err != nil || resume != nil}
			err := errors.Join(errors.New("there is no verifiable pending fresh installation to resume"), err)
			result.Error = installmachine.FailureDiagnostic(err)
			return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
		}
		if sourceSHA != resume.Identity.TargetManifest {
			if freshPATH && shell == "" {
				shell = options.Environment["SHELL"]
			}
			request := upgradeSourceOptions{index: recoveryIndex, channel: recoveryChannel}
			result, err := resumeOnlineFreshInstall(ctx, options, request, resume, lang, freshPATH, shell)
			if err != nil && result.Error == "" {
				result.Error = installmachine.FailureDiagnostic(err)
			}
			return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
		}
	}
	if freshProbe {
		if sourceDir != "" || sourceZIP != "" || sourceSHA != "" || freshPATH || shell != "" {
			return fail(errors.New("fresh machine dispatch probe accepts installation scope only"))
		}
		options.DryRun = true
		ready, pending, err := installmachine.ProbeFresh(ctx, options)
		if err != nil {
			return fail(err)
		}
		if pending {
			if _, err := fmt.Fprintln(stdout, "tenetora-fresh-index-recovery-v1"); err != nil {
				return fail(err)
			}
			return 4
		}
		if ready {
			return 0
		}
		return 3
	}
	if command == "install" && writing && !jsonOutput {
		firstInstall := func() bool {
			if sourceDir != "" || sourceZIP != "" {
				// A source-bearing command can request initial runtime
				// publication, including a just-installed home with no surfaces.
				ready, pending, err := installmachine.ProbeFresh(ctx, options)
				if err == nil && ready {
					return !pending
				}
			}
			pending, err := installmachine.Pending(ctx, homes.RuntimeHome)
			if pending || err != nil {
				return false
			}
			plan, err := installplan.Build(ctx, options)
			if err != nil || !plan.Ready || plan.SurfaceCount == 0 {
				return false
			}
			for _, unit := range plan.Units {
				for _, check := range unit.Checks {
					if check.Observed.State != "missing" || check.Observed.Source.Present {
						return false
					}
				}
			}
			return true
		}
		ctx, lang, err = chooseInstallLanguage(ctx, lang, stdin, stdout, stderr, firstInstall)
		if err != nil {
			fmt.Fprintln(stderr, localized(lang, "Installation stopped before a language was selected.", "未选择语言，安装已停止。"))
			return 1
		}
	}
	showProgress := writing && !jsonOutput && wantsInstallProgress(progress, stderr)
	var diagnostics *installBootstrapLog
	if command == "install" && writing && os.Getenv("TENETORA_BOOTSTRAP_LOG") == "1" {
		consoleError := stderr
		diagnostics, stdout, stderr = captureInstallBootstrapLog(stdout, stderr)
		defer func() {
			diagnostics.finish(ctx, homes, lang, consoleError, exitCode)
		}()
	}
	showApply, finishProgress := beginInstallProgress(stderr, lang, showProgress, false)
	defer func() { finishProgress(exitCode) }()
	if writing && command == "install" {
		defer func() {
			if exitCode == 0 {
				persistInstalledLanguage(ctx, homes, lang, stderr)
			}
		}()
	}
	if writing && scope == "both" && sourceSHA != "" && sourceDir == "" && sourceZIP == "" && !freshPATH && shell == "" {
		showApply()
		result, err := installmachine.Execute(ctx, installmachine.Request{Options: options, Now: options.Now, ExpectedRuntimeManifest: sourceSHA})
		if diagnostics != nil {
			diagnostics.attempted = result.Committed || len(result.Units) > 0
			diagnostics.settled = !result.RecoveryRequired && !result.ActivationDeferred
		}
		return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
	}
	if sourceDir != "" || sourceZIP != "" || sourceSHA != "" || freshPATH || shell != "" {
		if (sourceDir == "") == (sourceZIP == "") || sourceSHA == "" || shell != "" && !freshPATH || !writing {
			return fail(errors.New("fresh machine installation requires one explicit native bundle or ZIP and its manifest SHA256"))
		}
		if freshPATH && shell == "" {
			shell = options.Environment["SHELL"]
		}
		showApply()
		result, err := executeFreshInstall(ctx, options, sourceDir, sourceZIP, sourceSHA, freshPATH, shell, lang)
		if diagnostics != nil {
			// Source acquisition/verification can fail even when this caller
			// already has a valid runtime home. Only an applied fresh runtime
			// or a pending machine operation reaches diagnostic feedback.
			diagnostics.attempted = result.Activation != nil || result.RecoveryRequired
			diagnostics.settled = !result.RecoveryRequired && !result.ActivationDeferred
		}
		if err != nil && result.Error == "" {
			result.Error = installmachine.FailureDiagnostic(err)
		}
		return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
	}
	applyMachine := func() int {
		showApply()
		if diagnostics == nil {
			return runInstallMachine(ctx, options, lang, jsonOutput, stdout, stderr)
		}
		result, err := installmachine.Execute(ctx, installmachine.Request{Options: options, Now: options.Now})
		diagnostics.settled = !result.RecoveryRequired && !result.ActivationDeferred
		return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
	}
	if diagnostics != nil {
		diagnostics.attempted = true
		diagnostics.settled = true
	}
	if writing {
		pending, err := installmachine.Pending(ctx, homes.RuntimeHome)
		if err != nil {
			if diagnostics != nil {
				diagnostics.settled = false
			}
			result := installmachine.Result{Format: installmachine.Format, Action: command, Status: "BLOCKED",
				Units: []installmachine.UnitOutcome{}, RecoveryRequired: true, Error: inputguard.RedactOutput(err.Error())}
			return writeMachineResult(result, err, lang, jsonOutput, stdout, stderr)
		}
		if pending {
			// Recovery uses the retained original scope before inspecting a
			// fresh plan, which may now describe fewer installation surfaces.
			return applyMachine()
		}
	}
	plan, err := installplan.Build(ctx, options)
	if err != nil {
		return fail(err)
	}
	resources, err := installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
	if err != nil {
		return fail(err)
	}
	defer resources.Close()
	plan.RuntimeResources = &resources
	plan.Limitations = append(plan.Limitations, "runtime-resource-classification-is-not-replacement-authority")
	if writing {
		if options.Scope == "both" || plan.SurfaceCount > 1 || len(plan.Units) > 1 || plan.GovernanceCount > 0 {
			return applyMachine()
		}
		// A healthy single runtime adapter may already be fully converged. Keep
		// this no-op on the unit path before Git/project-machine coordination so
		// the real unit executor supplies its complete resource/result contract.
		if len(plan.Units) == 1 && len(plan.Units[0].Checks) == 1 &&
			plan.Units[0].Checks[0].Observed.State == "ok" {
			showApply()
			code := runInstallUnit(ctx, options, plan, resources, lang, jsonOutput, stdout, stderr)
			if diagnostics != nil {
				diagnostics.settled = code == 0
			}
			return code
		}
		projectMachine, err := installmachine.RequiresProjectMachine(ctx, options, plan)
		if err != nil {
			return fail(err)
		}
		if projectMachine {
			return applyMachine()
		}
		showApply()
		code := runInstallUnit(ctx, options, plan, resources, lang, jsonOutput, stdout, stderr)
		if diagnostics != nil {
			// A ready unit may fail partway through publication. Its failed
			// standalone result can leave a recovery snapshot in place.
			diagnostics.settled = code == 0 || !plan.Ready && plan.Overall != "RECOVERY_REQUIRED"
		}
		return code
	}
	if jsonOutput {
		if json.NewEncoder(stdout).Encode(plan) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s; %s=%d\n%s\n", localized(lang, "Installation preflight", "安装预检"), plan.Overall, localized(lang, "surfaces", "安装面"), plan.SurfaceCount, localized(lang, "Read-only plan; no installation was applied.", "只读计划；未应用安装变更。")); err != nil {
			return 1
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s; %s=%t\n", localized(lang, "Runtime resource layout", "运行时资源布局"), resources.Layout, localized(lang, "resources verified", "资源核验"), resources.RuntimeResourcesVerified); err != nil {
			return 1
		}
		for _, unit := range plan.Units {
			if _, err := fmt.Fprintf(stdout, "%s %s: %s\n", unit.Kind, inputguard.RedactOutput(unit.ProjectPath), unit.Overall); err != nil {
				return 1
			}
			for _, check := range unit.Checks {
				if _, err := fmt.Fprintf(stdout, "- %s:%s %s", check.Scope, check.Tool, check.Planned); err != nil {
					return 1
				}
				if check.Blocker != "" {
					if _, err := fmt.Fprint(stdout, " — "+inputguard.RedactOutput(check.Blocker)); err != nil {
						return 1
					}
				}
				if check.Recovery != nil && check.Recovery.Eligible && check.Recovery.Status == "required" {
					if _, err := fmt.Fprint(stdout, " — "+localized(lang, "owned installation recovery is required; this preview changed no installation files", "需要恢复本单元已有安装；本次预览未修改安装文件")); err != nil {
						return 1
					}
				}
				if verbose && check.Remediation != "" {
					if _, err := fmt.Fprint(stdout, " — "+inputguard.RedactOutput(check.Remediation)); err != nil {
						return 1
					}
				}
				if _, err := fmt.Fprintln(stdout); err != nil {
					return 1
				}
			}
			if unit.Governance.Blocker != "" {
				if _, err := fmt.Fprintln(stdout, inputguard.RedactOutput(unit.Governance.Blocker)); err != nil {
					return 1
				}
			}
		}
	}
	if plan.Overall == "BLOCKED" || plan.Overall == "PARTIAL" || plan.Overall == "RECOVERY_REQUIRED" {
		return 1
	}
	return 0
}

func executeFreshInstall(ctx context.Context, options installplan.Options, directory, filename, pin string, maintainPATH bool, shell, lang string) (result installmachine.Result, returned error) {
	if filename == "" {
		result, returned = installmachine.ExecuteFresh(ctx, options, directory, pin, maintainPATH, shell)
		if returned != nil && result.RecoveryRequired {
			return resumeFreshLocalHandoff(ctx, options, directory, pin, maintainPATH, shell, lang, result, returned)
		}
		return result, returned
	}
	result = installmachine.Result{Format: installmachine.Format, Action: "install", Status: "BLOCKED", Units: []installmachine.UnitOutcome{}}
	archive, err := releasefetch.OpenLocalArchive(ctx, filename, pin)
	if err != nil {
		return result, err
	}
	defer func() {
		if err := archive.Close(); err != nil {
			returned = errors.Join(returned, err)
			result.RecoveryRequired = true
			if result.Committed {
				result.Status = "PARTIAL"
			}
		}
	}()
	directory, err = archive.Materialize(ctx)
	if err != nil {
		return result, err
	}
	result, returned = installmachine.ExecuteFresh(ctx, options, directory, pin, maintainPATH, shell)
	if returned != nil && result.RecoveryRequired {
		return resumeFreshLocalHandoff(ctx, options, directory, pin, maintainPATH, shell, lang, result, returned)
	}
	return result, returned
}

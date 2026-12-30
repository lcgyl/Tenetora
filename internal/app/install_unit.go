package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installunit"
)

// Only explicit install/update actions reach this single-unit writer. A plan's
// ready bit describes capability; source and target authorization are still
// checked at the mutation boundary by the executor.
func runInstallUnit(ctx context.Context, options installplan.Options, plan installplan.Plan, source installownership.Report, lang string, jsonOutput bool, stdout, stderr io.Writer) int {
	result := installunit.Result{Format: installunit.Format, Action: options.Action, Status: "BLOCKED", Capability: "SKILLS_ONLY", Mode: options.Mode, Root: options.Root, Postflight: "not-run"}
	finish := func(err error) int {
		if err != nil {
			result.Error = inputguard.RedactOutput(err.Error())
		}
		if jsonOutput {
			if json.NewEncoder(stdout).Encode(result) != nil {
				return 1
			}
		} else {
			if _, writeErr := fmt.Fprintf(stdout, "%s: %s; %s=%s\n", localized(lang, "Installation unit", "安装单元"), result.Status, localized(lang, "postflight", "复检"), result.Postflight); writeErr != nil {
				return 1
			}
			if result.OfficialMarketplaceRepaired {
				if _, writeErr := fmt.Fprintln(stdout, localized(lang, "Repaired verified Codex official marketplace source paths.", "已修复通过核验的 Codex 官方市场来源路径。")); writeErr != nil {
					return 1
				}
			}
			if result.Error != "" {
				if _, writeErr := fmt.Fprintln(stderr, result.Error); writeErr != nil {
					return 1
				}
			}
		}
		if err != nil {
			if errors.Is(err, installunit.ErrUnsupported) {
				return 2
			}
			return 1
		}
		if !result.OperationCommitted || !result.Durable || result.RecoveryRequired || result.Postflight != "pass" {
			return 1
		}
		return 0
	}
	if (options.Action != "install" && options.Action != "update") || options.DryRun || options.Mode != "copy" && options.Mode != "auto" && options.Mode != "symlink" || plan.SurfaceCount != 1 || len(plan.Units) != 1 || len(plan.Units[0].Checks) != 1 {
		return finish(installunit.ErrUnsupported)
	}
	check := plan.Units[0].Checks[0]
	if check.CodexOwnedFallback && check.Tool == "codex" && options.CodexHooks == "auto" {
		options.CodexHooks = "project"
	}
	result.Tool, result.Scope, result.TargetRoot = check.Tool, check.Scope, check.InstallRoot
	projectLifecycle := check.Scope == "project" && (check.Tool == "codex" || check.Tool == "claude" || check.Tool == "zcode")
	runtimeAdapter := check.Tool == "opencode" || check.Tool == "pi" || check.Tool == "cursor"
	claudeNative := check.Tool == "claude" && check.Scope == "global"
	codexNative := check.Tool == "codex" && check.Scope == "global"
	projectFallback := check.Tool == "codex" && options.CodexHooks == "project"
	if check.Tool == "codex" && options.CodexHooks == "off" {
		_, found, e := installunit.CodexProjectRemovalTarget(ctx, installunit.Options{Root: options.Root, Homes: options.Homes, Tool: check.Tool, Scope: check.Scope, CodexHooks: options.CodexHooks, Environment: options.Environment})
		projectFallback = e == nil && found
	}
	nativePlugin := claudeNative || codexNative || projectFallback
	dshNative := check.Tool == "dsh" && check.Scope == "global"
	zcodeNative := check.Tool == "zcode" && check.Scope == "global"
	if check.Tool != "agents" && !projectLifecycle && !runtimeAdapter && !nativePlugin && !zcodeNative && !dshNative {
		return finish(installunit.ErrUnsupported)
	}
	// A read-only plan must not call an owned interrupted surface ready. An
	// explicit single-unit invocation can nevertheless reach its existing
	// executor, which reselects every input under locks before recovery/writes.
	recovery := check.Recovery
	resumeOwned := plan.Overall == "RECOVERY_REQUIRED" && plan.Units[0].Overall == "RECOVERY_REQUIRED" && plan.Units[0].Governance.Planned != "BLOCKED" && !check.NeedsConfirmation && check.Planned != "BLOCKED" && recovery != nil && recovery.Status == "required" && recovery.Eligible && !recovery.AuthorizationEligible && recovery.UnitID != "" && recovery.Tool == check.Tool && recovery.Scope == check.Scope && recovery.TargetRoot == check.InstallRoot
	if !plan.Ready && !resumeOwned {
		message := check.Blocker
		if message == "" {
			message = "installation preflight is blocked; no unit was applied"
		}
		return finish(errors.New(message))
	}
	shadow := runtimeAdapter && check.Planned == "SKILLS_ONLY" && check.RuntimeRole == "skills-only-shadow"
	if (!runtimeAdapter && !nativePlugin && !zcodeNative && !dshNative && check.Planned != "SKILLS_ONLY") || (runtimeAdapter && !shadow && check.Planned != "ACTIVE_PARTIAL" && check.Planned != "PENDING_TRUST") || (nativePlugin && check.Planned != "ACTIVE" && check.Planned != "PENDING_TRUST" && !(check.Planned == "SKILLS_ONLY" && (check.FallbackAccepted || projectFallback))) || (zcodeNative && check.Planned != "ACTIVE" && check.Planned != "ACTIVE_PARTIAL") || (dshNative && check.Planned != "ACTIVE_PARTIAL" && !(check.Planned == "SKILLS_ONLY" && (check.FallbackAccepted || projectFallback))) {
		return finish(installunit.ErrUnsupported)
	}
	if !source.RuntimeResourcesVerified || !source.SnapshotAvailable {
		return finish(errors.New("installation capability or native runtime ownership is not verified; no unit was applied"))
	}
	err := installmachine.WithStandaloneLease(ctx, options.Homes, check.WriteRoots, func() error {
		current, err := installownership.Revalidate(ctx, installownership.Options{Home: options.Homes.RuntimeHome}, source.Snapshot)
		if err != nil {
			return err
		}
		defer current.Close()
		result, err = installunit.Execute(ctx, installunit.Options{Action: options.Action, Root: options.Root, Homes: options.Homes, Tool: check.Tool, Scope: check.Scope, RuntimeRole: installunit.RuntimeRole(check.RuntimeRole), RuntimeOwnerScope: check.RuntimeOwnerScope, TargetRoot: check.InstallRoot, Mode: options.Mode, Force: options.Force, RequireFull: options.RequireFull, AllowSkillsOnly: options.AllowSkillsOnly, CodexHooks: options.CodexHooks, AllowTrackedCodexHooks: options.AllowTrackedCodexHooks, PruneShadowed: options.PruneShadowed, Now: options.Now, Environment: options.Environment})
		return err
	})
	if errors.Is(err, installmachine.ErrRecovery) {
		result.RecoveryRequired = true
	}
	return finish(err)
}

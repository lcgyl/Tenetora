package installplan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"

	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

func block(check *Check, code, message string) {
	check.Planned = "BLOCKED"
	check.DegradedReason = code
	check.Blocker = message
	check.FallbackAccepted = false
	check.NeedsConfirmation = false
}
func fallback(check *Check, api, code, message string) {
	check.Planned = "SKILLS_ONLY"
	check.PluginAPI = api
	check.DegradedReason = code
	check.Blocker = message
	check.HookMode = "skills-only"
	check.HooksState = "inactive"
}

func capability(ctx context.Context, o Options, row environmentstatus.ToolInstall, cap platform, report environmentstatus.Report, owner string) Check {
	check := Check{Tool: row.Tool, Scope: row.Scope, Maximum: cap.Maximum, Planned: cap.Maximum, ExpectedVersion: o.Version, ExistingVersion: row.Source.Version, Detected: row.CommandAvailable || surfacePresent(row), PluginAPI: "not-applicable", HookMode: row.HookMode, HooksState: row.HooksState, RuntimeRole: "effective", RuntimeOwnerScope: owner, RuntimePruneScopes: []string{}, Observed: row}
	check.CLIPath = commandPath(row.Command, o.Environment)
	check.InstallRoot, check.WriteRoots = writeRoots(ctx, o, row, cap)
	if row.Tool == "codex" && row.Scope == "project" && o.CodexHooks == "project" && report.Runtime.Status == "verified" {
		if _, err := installunit.CodexProjectInstallationTarget(ctx, installunit.Options{Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, Mode: o.Mode, CodexHooks: o.CodexHooks, Now: o.Now, Environment: o.Environment}); err != nil {
			block(&check, "project-fallback-existing-owner-conflict", err.Error())
			return check
		}
	}
	check.Writable = len(check.WriteRoots) > 0
	for _, root := range check.WriteRoots {
		check.Writable = check.Writable && writable(root, o.Homes.UserHome)
	}
	if check.ExistingVersion == "" {
		for _, skill := range row.Skills {
			if skill.Version != "" {
				check.ExistingVersion = skill.Version
				break
			}
		}
	}
	if !check.Writable {
		block(&check, "install-target-unwritable", "installation target cannot be safely written: "+row.InstallRoot)
		check.Remediation = "Select a writable scope/path or repair directory permissions"
		return check
	}
	if row.Tool == "codex" && o.CodexHooks == "off" && !o.codexProjectCompanion && report.Runtime.Status == "verified" {
		if err := installunit.AssessUnownedCodexProjectOff(ctx, installunit.Options{Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, CodexHooks: o.CodexHooks, Environment: o.Environment}); err != nil {
			block(&check, "project-fallback-ownership-conflict", err.Error())
			return check
		}
	}
	if row.Tool == "codex" && row.Scope == "global" && o.CodexHooks == "auto" && report.Runtime.Status == "verified" &&
		slices.Contains([]string{"query-unavailable", "cli-unsupported", "state-unreadable"}, row.PluginState) {
		eligible, err := installunit.AssessExistingCodexProjectFallback(ctx, installunit.Options{
			Action: o.Action, Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope,
			TargetRoot: check.InstallRoot, Mode: o.Mode, CodexHooks: "project", Now: o.Now, Environment: o.Environment,
		})
		if err == nil && eligible {
			o.CodexHooks = "project"
			selected := capability(ctx, o, row, cap, report, owner)
			selected.CodexOwnedFallback = true
			return selected
		}
	}
	if row.Tool == "codex" && row.Scope == "global" && o.CodexHooks != "project" && o.CodexHooks != "off" && report.Runtime.Status == "verified" {
		action := "install"
		if o.Existing || o.Action == "update" {
			action = "update"
		}
		eligible, err := installunit.AssessCodexNativeTransition(ctx, installunit.Options{Action: action, Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, TargetRoot: check.InstallRoot, Mode: o.Mode, CodexHooks: o.CodexHooks, PruneShadowed: o.PruneShadowed, AllowTrackedCodexHooks: o.AllowTrackedCodexHooks, Now: o.Now, Environment: o.Environment})
		if err != nil {
			if o.TakeoverLegacy && legacySurfaceCandidate(row) {
				fallback(&check, "legacy-takeover", "legacy-native-transition-deferred", "legacy native source was preserved; Codex native transition is deferred to a later explicit trust step")
				return check
			}
			block(&check, "codex-native-transition-conflict", err.Error())
			return check
		}
		check.SharedConfigMerge = eligible
	}
	unsafeSurface := row.State == "conflict" || row.State == "unreadable" || row.State == "stale"
	unverifiedSource := row.Source.Present && !row.Source.Canonical && row.Source.Kind != "skills-only" &&
		!(o.codexProjectCompanion && row.Source.Kind == "project-fallback")
	legacyTakeoverSource := o.TakeoverLegacy && (legacySourceCandidate(row) || legacySurfaceCandidate(row))
	zcodeUpgrade := o.machineUpgrade && row.Tool == "zcode" && row.Scope == "global"
	if (o.Mode == "copy" || o.Mode == "auto" || o.Mode == "symlink") && (check.RecoveryLocationMatches() || zcodeUpgrade) {
		action := "install"
		if o.Existing || o.Action == "update" {
			action = "update"
		}
		// Complete resource bytes can already be visible before this unit's
		// receipt commits. Inspect its transaction even when SDK observation
		// is canonical; a configured surface alone cannot prove a settled unit.
		unitOptions := installunit.Options{Action: action, Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, TargetRoot: check.InstallRoot, Mode: o.Mode, Force: o.Force, RequireFull: o.RequireFull, AllowSkillsOnly: o.AllowSkillsOnly, CodexHooks: o.CodexHooks, AllowTrackedCodexHooks: o.AllowTrackedCodexHooks, PruneShadowed: o.PruneShadowed, Now: o.Now, Environment: o.Environment}
		unitOptions.CodexProjectCompanion = o.codexProjectCompanion
		unitOptions.MachineDSHLoose = o.dshLooseSkills
		if cap.Installer == "runtime-adapter" {
			// Decode an existing unit against its recorded role while observing
			// the same selected desired scope as the later writer. This remains
			// a pure policy hint, never resource or recovery authorization.
			roleCheck := check
			runtimePlan(&roleCheck, o, report, cap)
			if roleCheck.Planned != "BLOCKED" {
				unitOptions.RuntimeRole = installunit.RuntimeRole(roleCheck.RuntimeRole)
				unitOptions.RuntimeOwnerScope = roleCheck.RuntimeOwnerScope
			}
		}
		assess := installunit.AssessRecovery
		if zcodeUpgrade {
			assess = installunit.AssessZCodeUpgradeRecovery
		}
		assessment, err := assess(ctx, unitOptions)
		if errors.Is(err, installunit.ErrZCodeStandaloneTransfer) {
			block(&check, "zcode-standalone-transfer-required", "The selected ZCode storage or cache requires a standalone transfer before the runtime can be upgraded")
			check.Remediation = "With the selected ZCode environment, run tenetora update --tools zcode --global, then retry the upgrade"
			return check
		}
		if errors.Is(err, installunit.ErrClaudeSDKRequired) {
			check.Recovery = &assessment
			check.PluginAPI = "unavailable-existing"
			block(&check, "native-cli-unavailable-existing-state", "Claude Code is unavailable while an existing native plugin cache requires inspection")
			check.Remediation = "Restore Claude Code on PATH, then retry"
			return check
		}
		// Capability planning does not require an installed runtime or surface
		// ownership. An observed unit with damaged recovery state is different:
		// canonical resource bytes cannot make that existing transaction ready.
		if assessment.UnitState == "present" && (err != nil || assessment.Status == "blocked") {
			check.Recovery = &assessment
			block(&check, "installation-recovery-blocked", "existing installation transaction cannot be safely inspected; existing resources were preserved")
			check.Remediation = "Review the installation transaction before retrying; force does not establish recovery ownership"
			return check
		}
		if err == nil && assessment.Eligible && assessment.Status == "required" && !assessment.AuthorizationEligible {
			check.Recovery = &assessment
		}
		if check.Recovery == nil && row.Tool == "cursor" && (unsafeSurface || unverifiedSource) {
			mergeable, err := installunit.AssessCursorMerge(ctx, unitOptions)
			check.SharedConfigMerge = err == nil && mergeable
		}
	}
	if row.Tool == "dsh" && check.Recovery == nil && !o.dshLooseSkills {
		profile := environmentstatus.ToolConfigurationHome("dsh", "global", o.Root, o.Homes, o.Environment)
		selection, _, err := dshintegration.InspectProfileDocuments(ctx, profile, o.Homes.UserHome)
		if err != nil || selection.Dependency != "" || selection.BundleSelected {
			block(&check, "dsh-profile-document-conflict", "DSH complete profile/patch document or selected bundle conflicts; existing resources were preserved")
			return check
		}
	}
	if row.Tool == "dsh" && (o.Mode == "copy" || o.Mode == "auto" || o.Mode == "symlink") && check.Recovery == nil && row.RegistrationState != "profile-missing" && report.Runtime.Status == "verified" {
		action := "install"
		if o.Existing || o.Action == "update" {
			action = "update"
		}
		unitOptions := installunit.Options{Action: action, Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, TargetRoot: check.InstallRoot, Mode: o.Mode, Force: o.Force, RequireFull: o.RequireFull, AllowSkillsOnly: o.AllowSkillsOnly, Now: o.Now, Environment: o.Environment}
		mergeable, err := installunit.AssessDSHMerge(ctx, unitOptions)
		if err != nil {
			block(&check, "dsh-profile-document-conflict", "DSH profile, complete patch document or owned bundle cannot be safely prepared; existing resources were preserved")
			return check
		}
		check.SharedConfigMerge = mergeable
	}
	if row.Tool == "codex" && (o.CodexHooks == "project" || o.CodexHooks == "off") && !o.codexProjectCompanion && check.Recovery == nil {
		action := "install"
		if o.Existing || o.Action == "update" {
			action = "update"
		}
		mergeable, err := installunit.AssessCodexProjectMerge(ctx, installunit.Options{Action: action, Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, TargetRoot: check.InstallRoot, Mode: o.Mode, CodexHooks: o.CodexHooks, AllowTrackedCodexHooks: o.AllowTrackedCodexHooks, PruneShadowed: o.PruneShadowed, Now: o.Now, Environment: o.Environment})
		check.SharedConfigMerge = err == nil && mergeable
	}
	if unsafeSurface && !legacyTakeoverSource && check.Recovery == nil && !check.SharedConfigMerge {
		block(&check, "installation-surface-conflict", "existing installation surface is unsafe or unreadable")
		check.Remediation = "Review existing resources; force does not establish their ownership"
		return check
	}
	if cap.Installer == "runtime-adapter" {
		if runtimePlan(&check, o, report, cap) {
			return check
		}
	}
	if unverifiedSource && !legacyTakeoverSource && check.Recovery == nil && !check.SharedConfigMerge {
		block(&check, "runtime-source-unverified", "existing runtime source is not verified for this home; preserve it for ownership review")
		return check
	}
	if row.Tool == "agents" {
		check.Planned, check.HookMode, check.HooksState = "SKILLS_ONLY", "skills-only", "not-applicable"
		return check
	}
	if row.Tool == "codex" && o.CodexHooks == "project" {
		projectFallback(ctx, &check, o, report)
		return check
	}
	if (row.Tool == "codex" || row.Tool == "claude" || row.Tool == "zcode") && row.Scope == "project" {
		fallback(&check, "scope-unsupported", "project-skills-only", "native plugins are user-scoped; project scope installs lifecycle skills only")
		check.Remediation = "Use global scope for native plugin/runtime hooks"
		return check
	}
	if row.Tool == "codex" && o.CodexHooks == "off" {
		fallback(&check, "disabled", "hooks-disabled-by-policy", "Codex hooks are disabled by the requested policy")
		check.HooksState = "disabled-by-policy"
		return check
	}
	if row.Tool == "codex" || row.Tool == "claude" {
		if !row.CommandAvailable {
			cache := filepath.Join(filepath.Dir(row.InstallRoot), "plugins", "cache", "tenetora-local", "tenetora")
			if _, err := os.Lstat(cache); !os.IsNotExist(err) {
				block(&check, "native-cli-unavailable-existing-state", "host CLI is unavailable while existing native cache resources require review")
				check.PluginAPI = "unavailable-existing"
				return check
			}
			fallback(&check, "unavailable", "native-cli-unavailable", "host CLI is unavailable; lifecycle skills can be installed, native runtime activation is deferred")
			check.Remediation = "Install or restore the host CLI, then rerun the installation"
			return check
		}
		check.PluginAPI = row.PluginState
		if o.Environment["TENETORA_NATIVE_PLUGINS"] == "0" {
			fallback(&check, "disabled", "native-plugins-disabled", "native plugin installation is disabled by TENETORA_NATIVE_PLUGINS=0")
			return check
		}
		// Repair uses the SDK's private staging result and the repaired
		// profile's postflight. The pre-repair profile can be unreadable
		// precisely because of the legacy registration being replaced.
		repair := row.Tool == "codex" && o.CodexLegacyRepair && o.CodexHooks == "native" &&
			report.Runtime.Status == "verified"
		if !repair && slices.Contains([]string{"query-disabled", "query-unavailable", "cli-unavailable", "cli-unsupported", "cli-timeout", "state-unreadable", "invalid"}, row.PluginState) {
			if row.Tool == "codex" && check.SharedConfigMerge {
				block(&check, "codex-native-sdk-unavailable", "canonical Codex project owner requires a usable native SDK; existing fallback preserved")
				return check
			}
			fallback(&check, row.PluginState, "native-plugin-api-unavailable", "host plugin metadata/API is unavailable; native activation cannot be planned")
			return check
		}
		if row.Tool == "codex" {
			check.HookMode = "native-plugin"
			if row.Source.Canonical && row.Source.Trusted && row.Source.Version == o.Version && row.RuntimeState == "active" {
				check.Planned = "ACTIVE"
				check.HooksState = "active-native"
			} else {
				check.Planned = "PENDING_TRUST"
				check.HooksState = "pending-native-trust"
				check.Remediation = "Review and trust the current generated hooks in the host after installation"
			}
		}
		return check
	}
	if row.Tool == "dsh" && row.RegistrationState == "profile-missing" {
		fallback(&check, "profile-missing", "dsh-profile-uninitialized", "DSH profile is not initialized; bundle activation is deferred")
		check.Remediation = "Initialize the DSH profile, or explicitly accept skills-only"
		return check
	}
	if row.Tool == "cursor" {
		check.Planned = "PENDING_TRUST"
		check.HooksState = "workspace-approval-pending"
		check.Remediation = "Workspace approval remains owned by Cursor; configured definitions are not approval"
	}
	return check
}

// legacySourceCandidate is deliberately narrow. A takeover may replace a
// host's old Tenetora registration after the machine coordinator has proven
// the legacy runtime home, but it must not waive checks for an arbitrary
// unverified or third-party source.
func legacySourceCandidate(row environmentstatus.ToolInstall) bool {
	if strings.HasPrefix(row.RuntimeState, "legacy") || strings.HasPrefix(row.PluginState, "legacy") {
		return true
	}
	return strings.Contains(row.DegradedReason, "legacy") || strings.Contains(row.HooksState, "legacy") || row.Source.Kind == "legacy"
}

func legacySurfaceCandidate(row environmentstatus.ToolInstall) bool {
	if row.Scope != "global" {
		return false
	}
	if row.Source.Present && !row.Source.Canonical && strings.HasPrefix(row.Source.Version, "0.") {
		return true
	}
	if row.Tool == "codex" && row.PluginState == "query-unavailable" {
		return true
	}
	return (row.State == "stale" || row.State == "conflict") && (row.Source.Kind == "skills-only" || row.Source.Kind == "runtime-adapter")
}

// An interrupted selected source can explain a partial skill/package view.
// It cannot explain another auto-loaded source or an activation collision.
// RecoveryLocationMatches checks the source selected by the host observation
// against the requested surface. Producers still verify the original journal.
func (check Check) RecoveryLocationMatches() bool {
	row, target := check.Observed, check.InstallRoot
	if row.HooksState == "activation-conflict" {
		return false
	}
	if row.Source.Present && row.Source.Kind == "runtime-adapter" {
		var selected string
		switch row.Tool {
		case "opencode":
			selected = filepath.Join(target, "plugins", "tenetora.js")
		case "pi":
			selected = filepath.Join(target, "extensions", "tenetora.ts")
		case "cursor":
			selected = filepath.Join(target, "hooks.json")
		default:
			return false
		}
		return row.Path == selected && row.Source.Locator == selected
	}
	return true
}

func commandPath(name string, env map[string]string) string {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return ""
	}
	names := []string{name}
	if runtime.GOOS == "windows" {
		names = append(names, name+".exe", name+".cmd", name+".bat")
	}
	for _, directory := range filepath.SplitList(env["PATH"]) {
		if directory == "" {
			continue
		}
		for _, candidate := range names {
			path := filepath.Join(directory, candidate)
			info, err := os.Stat(path)
			if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0111 != 0) {
				return path
			}
		}
	}
	return ""
}

func writeRoots(ctx context.Context, o Options, row environmentstatus.ToolInstall, cap platform) (string, []string) {
	if row.Tool == "codex" && o.CodexHooks == "off" && !o.codexProjectCompanion {
		if target, found, err := installunit.CodexProjectRemovalTarget(ctx, installunit.Options{Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, CodexHooks: o.CodexHooks, Environment: o.Environment}); err == nil && found {
			return target, []string{target, filepath.Join(target, "skills"), filepath.Join(o.Root, ".codex")}
		}
	}
	if row.Tool == "codex" && o.CodexHooks == "project" {
		base := o.Homes.UserHome
		if row.Scope == "project" {
			base = o.Root
		}
		target := filepath.Join(base, ".codex")
		if row.Scope == "project" {
			if value, err := installunit.CodexProjectInstallationTarget(ctx, installunit.Options{Root: o.Root, Homes: o.Homes, Tool: row.Tool, Scope: row.Scope, Mode: o.Mode, CodexHooks: o.CodexHooks, Environment: o.Environment, Now: o.Now}); err == nil {
				target = value
			}
		}
		if row.Scope == "global" {
			target = environmentstatus.ToolConfigurationHome("codex", "global", o.Root, o.Homes, o.Environment)
		}
		return target, []string{target, filepath.Join(target, "skills"), filepath.Join(o.Root, ".codex")}
	}
	if row.Tool == "claude" && row.Scope == "global" {
		// Native inventory reports the actually loaded package's skills path.
		// A repeat/update still targets the selected SDK profile, rather than
		// treating that observed source directory as a new installation home.
		home := environmentstatus.ToolConfigurationHome(row.Tool, row.Scope, o.Root, o.Homes, o.Environment)
		return home, []string{home, filepath.Join(home, "skills")}
	}
	primary := row.InstallRoot
	if cap.Installer == "runtime-adapter" || row.Scope == "global" && (row.Tool == "codex" || row.Tool == "claude" || row.Tool == "zcode") {
		primary = filepath.Dir(row.InstallRoot)
	}
	if row.Tool == "dsh" {
		primary, _ = installunit.DSHInstallationTarget(installunit.Options{Root: o.Root, Homes: o.Homes, Environment: o.Environment, MachineDSHLoose: o.dshLooseSkills})
	}
	roots := []string{primary}
	if row.InstallRoot != "" && row.Tool != "dsh" && row.InstallRoot != primary {
		roots = append(roots, row.InstallRoot)
	}
	if row.Tool == "dsh" && row.RegistrationState != "profile-missing" {
		roots = append(roots, row.InstallRoot)
	}
	if row.Tool == "zcode" && row.Scope == "global" {
		roots = append(roots, filepath.Join(o.Homes.UserHome, ".zcode"))
		if cache := o.Environment["ZCODE_PLUGIN_HOME"]; cache != "" {
			roots = append(roots, cache)
		}
	}
	slices.Sort(roots)
	roots = slices.Compact(roots)
	return primary, roots
}

func runtimePlan(check *Check, o Options, report environmentstatus.Report, cap platform) bool {
	configured := []environmentstatus.ToolInstall{}
	for _, row := range report.Tools {
		if row.Tool == check.Tool && row.Source.Present {
			configured = append(configured, row)
		}
	}
	owner := check.RuntimeOwnerScope
	// Explicit scope updates retain the original sole configured runtime owner.
	// Empty-scope machine updates keep their separately assigned owner.
	if (!o.Existing || o.Scope != "") && len(configured) == 1 {
		owner = configured[0].Scope
	}
	if owner == "" {
		owner = check.Scope
		if o.Scope == "both" {
			owner = cap.Preference
		}
	}
	check.RuntimeOwnerScope = owner
	if len(configured) > 1 {
		for _, row := range configured {
			if row.Scope != owner {
				check.RuntimePruneScopes = append(check.RuntimePruneScopes, row.Scope)
			}
		}
		if !o.PruneShadowed {
			block(check, "duplicate-runtime-adapters", "runtime adapters are configured in both global and project scope")
			check.Remediation = "Review the duplicate scopes before requesting managed shadow pruning"
		} else {
			block(check, "shadowed-runtime-ownership-unverified", "shadow pruning requires installation ownership evidence; matching configuration is insufficient")
			check.Remediation = "Complete the shared ownership preflight before any shadowed resource is removed"
		}
		return true
	}
	if check.Scope != owner {
		if len(configured) > 0 && configured[0].Scope == check.Scope {
			if o.Existing && o.Scope == "" && o.PruneShadowed && o.Mode == "copy" &&
				slices.Contains([]string{"opencode", "pi", "cursor"}, check.Tool) && configured[0].Source.Canonical {
				check.RuntimePruneScopes = append(check.RuntimePruneScopes, check.Scope)
			} else {
				block(check, "shadowed-runtime-ownership-unverified", "the selected machine runtime owner would shadow an existing unowned resource")
				return true
			}
		}
		check.Planned, check.RuntimeRole, check.HookMode = "SKILLS_ONLY", "skills-only-shadow", "skills-only-shadow"
		check.HooksState = "shadowed-by-" + owner + "-runtime"
		return true
	}
	return false
}

func projectFallback(ctx context.Context, check *Check, o Options, report environmentstatus.Report) {
	check.HookMode = "project-fallback"
	if o.Homes.RuntimeHome != filepath.Join(o.Homes.UserHome, ".tenetora") {
		block(check, "stable-runtime-home-unsupported", "Codex project fallback requires the default ~/.tenetora stable runtime home")
		return
	}
	if !check.Observed.CommandAvailable {
		block(check, "hook-inventory-unavailable", "Codex CLI is unavailable; project fallback cannot inspect native hook conflicts")
		return
	}
	if report.Runtime.Status != "verified" {
		block(check, "project-fallback-runtime-unverified", "project fallback requires a verified native runtime source")
		return
	}
	if o.Environment["TENETORA_NATIVE_PLUGINS"] == "0" {
		block(check, "hook-inventory-unavailable", "host hook inventory is disabled; project fallback cannot assume absence of native hooks")
		return
	}
	global, _ := findRow(report, "codex", "global")
	if global.Source.Present && global.Source.Kind != "project-fallback" && global.ActivationState != "disabled" {
		block(check, "project-fallback-native-conflict", "native Codex hooks are already configured; project fallback must not duplicate them")
		return
	}
	if slices.Contains([]string{"query-disabled", "cli-unavailable", "state-unreadable", "invalid", "cli-timeout"}, global.PluginState) && check.Observed.Source.Kind != "project-fallback" {
		block(check, "hook-inventory-unavailable", "Codex inventory is unavailable; fallback eligibility is unverified")
		return
	}
	if err := installunit.AssessCodexProjectCapability(ctx, installunit.Options{Root: o.Root, Homes: o.Homes, Tool: "codex", Scope: check.Scope, CodexHooks: o.CodexHooks, Environment: o.Environment, Now: o.Now}); err != nil {
		block(check, "project-fallback-inventory-unverified", err.Error())
		return
	}
	if !writable(filepath.Join(o.Root, ".codex"), o.Homes.UserHome) {
		block(check, "project-fallback-target-unwritable", "project hook target cannot be safely written")
		return
	}
	tracked, err := source.LifecycleTracked(ctx, o.Root, ".codex/hooks.json")
	if err != nil {
		block(check, "project-fallback-tracking-unavailable", "project hook tracking state could not be verified")
		return
	}
	if tracked && !o.AllowTrackedCodexHooks {
		block(check, "tracked-project-config", "project hook configuration is Git-tracked and requires explicit review")
		check.Remediation = "Review the tracked file before using --allow-tracked-codex-hooks"
		return
	}
	store, err := safeio.Open(o.Root)
	if err != nil {
		block(check, "project-fallback-unavailable", "project hook directory cannot be inspected")
		return
	}
	defer store.Close()
	input, readErr := codexintegration.SelectProjectDocument(ctx, store, "hooks.json", 1024*1024)
	if readErr != nil {
		block(check, "project-fallback-config-unreadable", "project hook configuration cannot be safely read")
		return
	}
	defer input.Close()
	raw := input.Raw
	if input.State == "present" && !check.SharedConfigMerge {
		payload, err := codexintegration.Materialize(ctx, o.Homes.RuntimeHome)
		if err != nil {
			block(check, "project-fallback-source-unavailable", "native project fallback definitions are unavailable")
			return
		}
		desired, err := codexintegration.ProjectFallback(payload)
		if err != nil {
			block(check, "project-fallback-source-unavailable", "project fallback definitions are invalid")
			return
		}
		if _, err := codexintegration.MergeProject(raw, desired, nil); err != nil {
			block(check, "project-fallback-ownership-conflict", "project hook configuration has conflicting or unowned Tenetora entries")
			return
		}
	}
	if err := input.Check(ctx); err != nil {
		block(check, "project-fallback-input-changed", "project hook inputs changed during preflight")
		return
	}
	check.Planned, check.HooksState = "PENDING_TRUST", "pending-project-trust"
	if check.Observed.Source.Canonical && check.Observed.Source.Trusted && check.Observed.Source.Version == o.Version {
		check.Planned, check.HooksState = "ACTIVE", "active-project-fallback"
	}
	check.Remediation = "Review and trust the generated project hooks after installation; plan metadata grants no write ownership"
}

func expectedSkills(check Check) bool {
	return check.FallbackAccepted || check.Maximum == "SKILLS_ONLY" || check.RuntimeRole == "skills-only-shadow" || check.Scope == "project" && check.PluginAPI == "scope-unsupported" || safeNativeFallback(check)
}
func safeNativeFallback(check Check) bool {
	return (check.Tool == "codex" || check.Tool == "claude") && check.Scope == "global" && check.PluginAPI == "unavailable" && check.DegradedReason == "native-cli-unavailable" && check.Planned == "SKILLS_ONLY"
}

func resolveFallback(check *Check, o Options) {
	if check.Planned != "SKILLS_ONLY" || check.Maximum == "SKILLS_ONLY" || check.RuntimeRole == "skills-only-shadow" {
		return
	}
	if o.RequireFull {
		block(check, "full-capability-required", "selected tool cannot reach its platform maximum: "+check.Blocker)
		return
	}
	if check.Scope == "project" && check.PluginAPI == "scope-unsupported" || safeNativeFallback(*check) || check.Tool == "codex" && (o.CodexHooks == "auto" || o.CodexHooks == "off") || o.AllowSkillsOnly {
		check.FallbackAccepted = true
		return
	}
	check.NeedsConfirmation = true
	check.Remediation = "Repair the environment, omit this tool, or explicitly accept --allow-skills-only"
	if !o.DryRun && o.Action != "preflight" {
		check.Planned = "BLOCKED"
	}
}

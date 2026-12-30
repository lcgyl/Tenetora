package installplan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/projectdiscovery"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type platform struct {
	Maximum      string `json:"maximum_capability"`
	DefaultScope string `json:"default_scope"`
	Preference   string `json:"both_runtime_preference"`
	Installer    string `json:"installer"`
}

func platforms() (map[string]platform, error) {
	_, names, err := tenetora.PlatformResource()
	if err != nil {
		return nil, err
	}
	var data struct {
		Schema    int                        `json:"schema_version"`
		Platforms map[string]json.RawMessage `json:"platforms"`
	}
	if err := strictjson.Decode(tenetora.PlatformContractBytes(), &data); err != nil {
		return nil, err
	}
	if data.Schema != 1 || len(data.Platforms) != 8 {
		return nil, errors.New("platform contract unavailable")
	}
	result := map[string]platform{}
	for _, name := range names {
		var fields map[string]json.RawMessage
		if err := strictjson.Decode(data.Platforms[name], &fields); err != nil {
			return nil, err
		}
		var value platform
		for key, target := range map[string]*string{"maximum_capability": &value.Maximum, "default_scope": &value.DefaultScope, "both_runtime_preference": &value.Preference, "installer": &value.Installer} {
			if err := strictjson.Decode(fields[key], target); err != nil {
				return nil, err
			}
		}
		if !slices.Contains([]string{"global", "project"}, value.DefaultScope) || !slices.Contains([]string{"global", "project"}, value.Preference) || !slices.Contains([]string{"skills", "native-marketplace", "runtime-adapter", "zcode-native", "cordis-bundle"}, value.Installer) {
			return nil, errors.New("invalid embedded installation planning contract")
		}
		result[name] = value
	}
	return result, nil
}

var versionPattern = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)

func normalize(options Options) (Options, error) {
	if options.Now.IsZero() {
		return options, errors.New("installation planning requires an explicit observation clock")
	}
	if options.Version == "" {
		options.Version = buildinfo.Version
	}
	if !versionPattern.MatchString(options.Version) {
		return options, errors.New("invalid target package version")
	}
	if options.Action == "" {
		options.Action = "preflight"
	}
	if !slices.Contains([]string{"preflight", "install", "update", "upgrade"}, options.Action) {
		return options, errors.New("invalid installation planning action")
	}
	if !slices.Contains([]string{"", "global", "project", "both"}, options.Scope) {
		return options, errors.New("invalid installation scope")
	}
	if options.Tools == "" {
		options.Tools = "auto"
	}
	if options.Mode == "" {
		options.Mode = "auto"
	}
	if !slices.Contains([]string{"auto", "copy", "symlink"}, options.Mode) {
		return options, errors.New("invalid installation mode")
	}
	if options.CodexHooks == "" {
		options.CodexHooks = "auto"
	}
	if !slices.Contains([]string{"auto", "native", "project", "off"}, options.CodexHooks) {
		return options, errors.New("invalid Codex hook policy")
	}
	if options.AllowSkillsOnly && options.RequireFull {
		return options, errors.New("skills-only acceptance and require-full are mutually exclusive")
	}
	homes, err := installregistry.ResolveHomes(installregistry.Config{UserHome: options.Homes.UserHome, OSUserHome: options.Homes.OSUserHome, RuntimeHome: options.Homes.RuntimeHome, RegistryHome: options.Homes.RegistryHome})
	if err != nil {
		return options, err
	}
	options.Homes = homes
	options.Root, err = installregistry.NormalizePath(options.Root, homes.UserHome)
	if err != nil {
		return options, err
	}
	info, err := os.Lstat(options.Root)
	if err != nil || !info.IsDir() {
		return options, errors.New("selected project directory is unavailable")
	}
	if options.Existing && (options.Scope == "project" || options.Scope == "both") && installregistry.IsReservedProjectRoot(options.Root, homes) {
		return options, errors.New("selected project is a reserved machine or user home")
	}
	return options, nil
}

// Build observes only the selected homes, registry and bounded discoveries.
// The result is not an installation receipt, ownership decision or authority.
func Build(ctx context.Context, options Options) (Plan, error) {
	return buildPlan(ctx, options, false, nil)
}

// BuildUpgrade observes every existing DSH installation tied to the selected
// runtime before the coordinator allows that shared runtime to change.
func BuildUpgrade(ctx context.Context, options Options) (Plan, error) {
	return buildPlan(ctx, options, true, nil)
}

// BuildReservedUpgrade keeps the authenticated DSH selection of an interrupted
// request, including explicitly selected external paths. Other capabilities
// and all target identities still require fresh observation.
func BuildReservedUpgrade(ctx context.Context, options Options, original Plan) (Plan, error) {
	var targets []installunit.DSHMachineTarget
	for _, unit := range original.Units {
		for _, check := range unit.Checks {
			if check.Tool == "dsh" && check.Scope == "global" && check.DSHUnitID != "" {
				targets = append(targets, installunit.DSHMachineTarget{Root: check.InstallRoot, UnitID: check.DSHUnitID, Loose: check.DSHLooseSkills})
			}
		}
	}
	return buildPlan(ctx, options, true, targets)
}

func buildPlan(ctx context.Context, options Options, upgrade bool, originalDSH []installunit.DSHMachineTarget) (result Plan, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	result = Plan{Format: Format, Phase: "preflight", ReadOnly: true, Overall: "BLOCKED", Units: []Unit{}, StaleProjects: []string{}, DiscoveredProjects: []string{}, AuthorizationEligible: false, DiscoveryScope: "registered-and-current-project-only", Limitations: []string{"read-only-plan-not-installation-or-execution-authority", "configuration-is-not-ownership-or-host-approval", "write-stage-must-revalidate-inputs-and-writability", "automatic-project-discovery-not-run"}}
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			result.Overall = "BLOCKED"
			result.Ready = false
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	options, err := normalize(options)
	if err != nil {
		return result, err
	}
	result.PackageVersion, result.ProjectPath, result.Scope, result.Existing = options.Version, options.Root, options.Scope, options.Existing
	options.machineUpgrade = upgrade
	result.Action = options.Action
	if !options.Existing {
		result.DiscoveryScope = "selected-installation-scopes"
	}
	result.DryRun, result.Mode, result.Force = options.DryRun, options.Mode, options.Force
	result.TakeoverLegacy = options.TakeoverLegacy
	result.AllowSkillsOnly, result.RequireFull, result.CodexHooks = options.AllowSkillsOnly, options.RequireFull, options.CodexHooks
	result.AllowTrackedCodexHooks, result.PruneShadowed = options.AllowTrackedCodexHooks, options.PruneShadowed
	caps, err := platforms()
	if err != nil {
		return result, err
	}
	raw := options.Tools
	if options.Existing && (slices.Contains(strings.Split(raw, ","), "auto") || slices.Contains(strings.Split(raw, ","), "all")) {
		raw = "all"
	}
	tools, _, err := environmentstatus.ParseTools(raw, options.Root, options.Homes, options.Environment)
	if err != nil {
		return result, err
	}
	registry, err := installregistry.Read(ctx, installregistry.Options{Homes: options.Homes})
	if err != nil {
		return result, err
	}
	result.RegistryRevision = registry.Document.Revision
	reports := map[string]environmentstatus.Report{}
	collect := func(root string) (environmentstatus.Report, error) {
		if value, ok := reports[root]; ok {
			return value, nil
		}
		value, err := environmentstatus.Collect(ctx, environmentstatus.Options{Root: root, Homes: options.Homes, Tools: tools, Scope: "both", Now: options.Now, Environment: options.Environment})
		if err == nil {
			reports[root] = value
		}
		return value, err
	}
	current, err := collect(options.Root)
	if err != nil {
		return result, err
	}
	var dshTargets []installunit.DSHMachineTarget
	var dshErr error
	if upgrade {
		if slices.Contains(tools, "dsh") && options.Scope != "project" {
			if len(originalDSH) != 0 {
				roots := make([]string, 0, len(originalDSH))
				for _, target := range originalDSH {
					roots = append(roots, target.Root)
				}
				dshTargets, dshErr = installunit.VerifyDSHMachineUpgradeTargets(ctx, options.Homes.RuntimeHome, roots)
				if dshErr == nil && !slices.Equal(dshTargets, originalDSH) {
					dshErr = installunit.ErrDSHMachineUpgradeScope
				}
			} else {
				dshTargets, dshErr = installunit.DSHMachineUpgradeTargets(ctx, installunit.Options{Homes: options.Homes, Environment: options.Environment})
			}
		} else {
			dshErr = installunit.CheckDSHMachineUpgradeTargets(ctx, options.Homes.RuntimeHome, nil)
		}
	}
	units, stale, discovered, err := selectUnits(ctx, options, tools, caps, registry, current, collect, len(dshTargets) > 0 || dshErr != nil)
	if err != nil {
		return result, err
	}
	result.Units, result.StaleProjects, result.DiscoveredProjects = units, stale, discovered
	if len(options.Discoveries) > 0 {
		result.DiscoveryScope = "registered-current-and-revalidated-bounded-discoveries"
	}
	assignOwners(result.Units, caps)
	codexProjectSelected := map[string]bool{}
	codexGlobalOwner := map[string]bool{}
	if options.CodexHooks == "project" || options.CodexHooks == "off" {
		for _, unit := range result.Units {
			if slices.Contains(unit.Targets["codex"], "project") {
				codexProjectSelected[unit.ProjectPath] = true
			}
		}
		for _, unit := range result.Units {
			if !codexProjectSelected[unit.ProjectPath] || !slices.Contains(unit.Targets["codex"], "global") {
				continue
			}
			eligible, err := installunit.AssessCodexProjectMerge(ctx, installunit.Options{
				Action: options.Action, Root: unit.ProjectPath, Homes: options.Homes, Tool: "codex", Scope: "global",
				Mode: options.Mode, CodexHooks: "project", Now: options.Now, Environment: options.Environment,
			})
			codexGlobalOwner[unit.ProjectPath] = err == nil && eligible
		}
	}
	for i := range result.Units {
		unit := &result.Units[i]
		observed, err := collect(unit.ProjectPath)
		if err != nil {
			return result, err
		}
		for _, tool := range tools {
			for _, scope := range unit.Targets[tool] {
				row, ok := findRow(observed, tool, scope)
				if !ok {
					return result, fmt.Errorf("missing %s %s capability observation", scope, tool)
				}
				selectedOptions := options
				if tool == "codex" {
					selectedOptions.Root = unit.ProjectPath
				}
				isCodexCompanion := tool == "codex" && codexProjectSelected[unit.ProjectPath] &&
					(scope == "global" && !codexGlobalOwner[unit.ProjectPath] || scope == "project" && codexGlobalOwner[unit.ProjectPath])
				if isCodexCompanion {
					selectedOptions.CodexHooks = "off"
					selectedOptions.RequireFull = false
					selectedOptions.codexProjectCompanion = true
				}
				check := capability(ctx, selectedOptions, row, caps[tool], observed, unit.RuntimeOwners[tool])
				if upgrade && tool == "dsh" && scope == "global" {
					checks, err := []Check{check}, dshErr
					if err == nil && len(dshTargets) > 0 {
						checks, err = dshUpgradeChecks(ctx, selectedOptions, caps[tool], dshTargets)
					}
					if err != nil {
						block(&check, "dsh-runtime-upgrade-coverage", inputguard.RedactOutput(err.Error()))
						checks = []Check{check}
					}
					for _, selected := range checks {
						resolveFallback(&selected, selectedOptions)
						unit.Checks = append(unit.Checks, selected)
						result.NeedsConfirmation = result.NeedsConfirmation || selected.NeedsConfirmation
						result.SurfaceCount++
					}
					continue
				}
				if check.RuntimeOwnerScope != "" {
					unit.RuntimeOwners[tool] = check.RuntimeOwnerScope
				}
				resolveFallback(&check, selectedOptions)
				if isCodexCompanion && check.Planned == "SKILLS_ONLY" {
					check.CodexProjectCompanion = true
					check.HooksState = "managed-by-other-scope"
					check.Blocker, check.Remediation, check.DegradedReason = "", "", ""
					check.NeedsConfirmation, check.FallbackAccepted = false, true
				}
				unit.Checks = append(unit.Checks, check)
				if check.NeedsConfirmation {
					result.NeedsConfirmation = true
				}
				result.SurfaceCount++
			}
		}
		if unit.Kind == "project" {
			unit.Governance = governancePlan(ctx, unit.ProjectPath, options.Homes.RuntimeHome)
			result.ProjectCount++
			if unit.GovernanceOnly || unit.Governance.Classification == "legacy-owned" {
				result.GovernanceCount++
			}
		}
		unit.Overall, unit.Ready = overall(unit.Checks, unit.Governance.Planned == "BLOCKED")
	}
	if options.PruneShadowed && (options.CodexHooks == "native" || options.CodexHooks == "auto") {
		if retired := planOwnedCodexHookRetirement(ctx, options, result.Units, current, caps["codex"]); retired != nil {
			result.Units = append(result.Units, *retired)
			result.SurfaceCount++
		}
	}
	result.WorkCount = result.SurfaceCount + result.GovernanceCount
	result.Overall, result.Ready = machineOverall(result.Units)
	if dshErr != nil && (!slices.Contains(tools, "dsh") || options.Scope == "project") {
		result.Overall, result.Ready = "BLOCKED", false
		result.Limitations = append(result.Limitations, inputguard.RedactOutput(dshErr.Error()))
	}
	if len(result.Units) == 0 {
		result.Overall = "BLOCKED"
		result.Ready = false
		result.Limitations = append(result.Limitations, "no-existing-installation-surfaces-matched")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// Discovery identity is a read-only snapshot, never lasting write authority.
	for _, entry := range options.Discoveries {
		if err := projectdiscovery.Revalidate(ctx, entry); err != nil {
			return result, err
		}
	}
	return result, nil
}

func dshUpgradeChecks(ctx context.Context, options Options, cap platform, targets []installunit.DSHMachineTarget) ([]Check, error) {
	checks := make([]Check, 0, len(targets))
	for _, target := range targets {
		selected := options
		selected.Environment = installunit.DSHMachineEnvironment(options.Environment, target.Root, target.Loose)
		selected.dshLooseSkills = target.Loose
		observed, err := environmentstatus.Collect(ctx, environmentstatus.Options{Root: options.Root, Homes: options.Homes,
			Tools: []string{"dsh"}, Scope: "global", Now: options.Now, Environment: selected.Environment, DSHLooseSkills: target.Loose})
		if err != nil {
			return nil, err
		}
		row, ok := findRow(observed, "dsh", "global")
		if !ok {
			return nil, errors.New("missing DSH upgrade target observation")
		}
		check := capability(ctx, selected, row, cap, observed, "")
		if check.InstallRoot != target.Root || (row.RegistrationState == "profile-missing") != target.Loose {
			return nil, installunit.ErrDSHMachineUpgradeScope
		}
		check.DSHUnitID, check.DSHLooseSkills = target.UnitID, target.Loose
		checks = append(checks, check)
	}
	return checks, nil
}

func planOwnedCodexHookRetirement(ctx context.Context, options Options, units []Unit, report environmentstatus.Report, cap platform) *Unit {
	global := false
	for _, unit := range units {
		if unit.ProjectPath != options.Root {
			continue
		}
		for _, check := range unit.Checks {
			if check.Tool == "codex" && check.Scope == "global" && check.Blocker == "" &&
				(check.Planned == "ACTIVE" || check.Planned == "PENDING_TRUST") {
				global = true
			}
			if check.Tool == "codex" && check.Scope == "project" {
				return nil
			}
		}
	}
	if !global {
		return nil
	}
	eligible, err := installunit.AssessExistingCodexProjectFallback(ctx, installunit.Options{
		Action: "update", Root: options.Root, Homes: options.Homes, Tool: "codex", Scope: "project", Mode: "auto",
		Now: options.Now, Environment: options.Environment,
	})
	row, found := findRow(report, "codex", "project")
	if err != nil || !eligible || !found {
		return nil
	}
	options.CodexHooks, options.Mode, options.RequireFull = "off", "auto", false
	check := capability(ctx, options, row, cap, report, "")
	resolveFallback(&check, options)
	check.CodexHookRetirement = true
	status, ready := overall([]Check{check}, false)
	return &Unit{Key: "codex-hook:" + options.Root, Kind: "project", ProjectPath: options.Root,
		Targets: map[string][]string{"codex": {"project"}}, Checks: []Check{check}, Overall: status, Ready: ready}
}

func findRow(report environmentstatus.Report, tool, scope string) (environmentstatus.ToolInstall, bool) {
	for _, row := range report.Tools {
		if row.Tool == tool && row.Scope == scope {
			return row, true
		}
	}
	return environmentstatus.ToolInstall{}, false
}

func governancePlan(ctx context.Context, root, home string) Governance {
	value, err := governance.ClassifyMachineGovernance(ctx, root, home)
	result := Governance{Planned: "READY", Classification: value.Status, Code: value.Code}
	if err != nil {
		result.Planned, result.Blocker = "BLOCKED", "governance inspection failed"
		return result
	}
	if !slices.Contains([]string{"absent", "canonical", "canonical-with-foreign", "canonical-with-preserved-legacy", "legacy-owned"}, value.Status) {
		result.Planned, result.Blocker = "BLOCKED", "project governance requires review: "+value.Status
		result.Remediation = "Review the project governance; installation does not overwrite project rules or grant migration approval"
	}
	return result
}

func writable(path, user string) bool {
	selected, err := installregistry.NormalizePath(path, user)
	if err != nil {
		return false
	}
	for {
		info, err := os.Lstat(selected)
		if err == nil {
			return info.IsDir() && info.Mode().Perm()&0222 != 0 && info.Mode().Perm()&0111 != 0 && directoryWritable(selected)
		}
		if !os.IsNotExist(err) {
			return false
		}
		parent := filepath.Dir(selected)
		if parent == selected {
			return false
		}
		selected = parent
	}
}

func overall(checks []Check, blocked bool) (string, bool) {
	if blocked {
		return "BLOCKED", false
	}
	partial, pending, recovery, ready := false, false, false, true
	for _, c := range checks {
		if c.Planned == "BLOCKED" {
			return "BLOCKED", false
		}
		partial = partial || c.Planned == "SKILLS_ONLY" && c.Maximum != "SKILLS_ONLY" && c.RuntimeRole != "skills-only-shadow" && !expectedSkills(c)
		pending = pending || c.Planned == "PENDING_TRUST"
		recovery = recovery || c.Recovery != nil && c.Recovery.Eligible && c.Recovery.Status == "required"
		ready = ready && !c.NeedsConfirmation
	}
	if recovery {
		return "RECOVERY_REQUIRED", false
	}
	if partial {
		return "PARTIAL", ready
	}
	if pending {
		return "PENDING_TRUST", ready
	}
	return "READY", ready
}

func machineOverall(units []Unit) (string, bool) {
	value, ready := "READY", true
	for _, unit := range units {
		if unit.Overall == "BLOCKED" {
			return "BLOCKED", false
		}
		if unit.Overall == "RECOVERY_REQUIRED" {
			value = "RECOVERY_REQUIRED"
		} else if value == "RECOVERY_REQUIRED" {
			// Keep the recovery obligation visible across the remaining units.
		} else if unit.Overall == "PARTIAL" {
			value = "PARTIAL"
		} else if value != "PARTIAL" && unit.Overall == "PENDING_TRUST" {
			value = "PENDING_TRUST"
		}
		ready = ready && unit.Ready
	}
	return value, ready
}

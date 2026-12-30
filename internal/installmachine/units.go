package installmachine

import (
	"errors"
	"fmt"
	"slices"

	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installunit"
)

var ErrUnsupported = errors.New("requested machine installation participant is not implemented at this migration stage")

type unitRequest struct {
	key                     string
	project                 string
	dshUnitID               string
	options                 installunit.Options
	requiresRestoredAbsence bool
	codexHookRetirement     bool
}

// selectUnitRequests only maps a refreshed capability plan into explicit
// producer requests. It does not grant ownership, skip a producer's retained
// checks, or let a successful global scope satisfy a blocked project scope.
func selectUnitRequests(options installplan.Options, plan installplan.Plan) ([]unitRequest, []installplan.Unit, error) {
	if plan.NeedsConfirmation || len(plan.Units) == 0 {
		return nil, nil, errors.New("machine installation preflight is blocked; no participant was applied")
	}
	requests := []unitRequest{}
	codexProjectCompanions := map[string]bool{}
	for _, unit := range plan.Units {
		for _, check := range unit.Checks {
			if check.Tool == "codex" && check.Scope == "project" && check.CodexProjectCompanion {
				codexProjectCompanions[unit.ProjectPath] = true
			}
		}
	}
	governance := []installplan.Unit{}
	keys := map[string]bool{}
	restoredCandidateSeen := false
	for _, unit := range plan.Units {
		if unit.Governance.Planned == "BLOCKED" || len(unit.Checks) == 0 && !unit.GovernanceOnly {
			return nil, nil, fmt.Errorf("selected installation unit %s is blocked", unit.Key)
		}
		if unit.GovernanceOnly {
			if !unit.Ready || len(unit.Checks) != 0 || !slices.Contains([]string{"canonical", "canonical-with-foreign", "canonical-with-preserved-legacy", "legacy-owned"}, unit.Governance.Classification) {
				return nil, nil, ErrUnsupported
			}
			governance = append(governance, unit)
			continue
		}
		// Surface installation does not satisfy existing project governance.
		// The coordinator verifies and prepares governance independently.
		if unit.Kind == "project" && unit.Governance.Classification != "" && unit.Governance.Classification != "absent" {
			if !slices.Contains([]string{"canonical", "canonical-with-foreign", "canonical-with-preserved-legacy", "legacy-owned"}, unit.Governance.Classification) {
				return nil, nil, ErrUnsupported
			}
			governance = append(governance, unit)
		}
		unitRestoredCandidate := false
		for _, check := range unit.Checks {
			if options.CodexLegacyRepair && check.Tool == "codex" && check.Scope == "global" &&
				check.Planned == "BLOCKED" && check.Blocker != "" {
				return nil, nil, fmt.Errorf("Codex repair preflight blocked: %s", check.Blocker)
			}
			codexPolicy, requireFull := options.CodexHooks, options.RequireFull
			mode := options.Mode
			if check.CodexHookRetirement {
				if check.Tool != "codex" || check.Scope != "project" || !options.PruneShadowed ||
					(codexPolicy != "native" && codexPolicy != "auto") {
					return nil, nil, ErrUnsupported
				}
				codexPolicy, mode, requireFull = "off", "auto", false
			}
			if check.CodexOwnedFallback {
				if check.Tool != "codex" || check.Scope != "global" || codexPolicy != "auto" {
					return nil, nil, ErrUnsupported
				}
				codexPolicy = "project"
			}
			if check.CodexProjectCompanion {
				if check.Tool != "codex" || codexPolicy != "project" && codexPolicy != "off" || check.Planned != "SKILLS_ONLY" {
					return nil, nil, ErrUnsupported
				}
				codexPolicy, requireFull = "off", false
			}
			globalMarketplace := check.Scope == "global" && (check.Tool == "claude" || check.Tool == "codex" && codexPolicy != "project")
			projectHook := check.Tool == "codex" && codexPolicy == "project"
			dsh := check.Scope == "global" && check.Tool == "dsh"
			zcode := check.Scope == "global" && check.Tool == "zcode"
			runtime := slices.Contains([]string{"opencode", "pi", "cursor"}, check.Tool)
			lifecycle := dsh || zcode || globalMarketplace || projectHook || check.Tool == "agents" || check.Scope == "project" && slices.Contains([]string{"codex", "claude", "zcode"}, check.Tool)
			restoredCandidate := options.Action == "install" && (lifecycle || runtime) && options.Mode == "copy" && check.Planned == "BLOCKED" && check.DegradedReason == "installation-surface-conflict" && check.Observed.State == "conflict" && check.Writable && !check.NeedsConfirmation
			if restoredCandidate && !check.RecoveryLocationMatches() {
				return nil, nil, fmt.Errorf("selected installation surface %s:%s has an independently configured source", check.Scope, check.Tool)
			}
			unitRestoredCandidate = unitRestoredCandidate || restoredCandidate
			acceptedMode := options.Mode == "copy" || options.Mode == "auto" ||
				options.Mode == "symlink"
			acceptedSkills := check.Planned == "SKILLS_ONLY" && (check.Blocker == "" || check.FallbackAccepted && (globalMarketplace || dsh || check.PluginAPI == "scope-unsupported"))
			acceptedRuntime := check.Blocker == "" && ((runtime || dsh || zcode) && check.Planned == "ACTIVE_PARTIAL" ||
				check.Tool == "cursor" && check.Planned == "PENDING_TRUST" ||
				(globalMarketplace || projectHook || zcode) && check.Planned == "ACTIVE" ||
				(globalMarketplace && check.Tool == "codex" || projectHook) && check.Planned == "PENDING_TRUST")
			recoveryPending := check.Recovery != nil && check.Recovery.Eligible && check.Recovery.Status == "required"
			if !lifecycle && !runtime || !acceptedMode || !acceptedSkills && !acceptedRuntime && !restoredCandidate || check.NeedsConfirmation || recoveryPending {
				return nil, nil, fmt.Errorf("%w: participant %s:%s planned=%s blocker=%s degraded=%s lifecycle=%t runtime=%t skills=%t runtime_capability=%t confirmation=%t recovery=%t", ErrUnsupported, check.Tool, check.Scope, check.Planned, check.Blocker, check.DegradedReason, lifecycle, runtime, acceptedSkills, acceptedRuntime, check.NeedsConfirmation, recoveryPending)
			}
			key := unit.Key + ":" + check.Scope + ":" + check.Tool
			environment := options.Environment
			if check.DSHUnitID != "" {
				if !dsh || !options.Existing {
					return nil, nil, ErrUnsupported
				}
				key += ":" + check.DSHUnitID
				environment = installunit.DSHMachineEnvironment(environment, check.InstallRoot, check.DSHLooseSkills)
			}
			if keys[key] {
				return nil, nil, errors.New("machine plan contains duplicate participants")
			}
			keys[key] = true
			role := installunit.RuntimeRole(check.RuntimeRole)
			if restoredCandidate && runtime && check.RuntimeOwnerScope != "" && check.RuntimeOwnerScope != check.Scope {
				// A conflict returns from preflight before it labels the shadow.
				// Retain the planned owner and still require the authenticated absence.
				role = installunit.RuntimeSkillsOnlyShadow
			}
			requests = append(requests, unitRequest{key: key, project: unit.ProjectPath, dshUnitID: check.DSHUnitID, requiresRestoredAbsence: restoredCandidate, codexHookRetirement: check.CodexHookRetirement, options: installunit.Options{
				Action: options.Action, Root: unit.ProjectPath, Homes: options.Homes,
				Tool: check.Tool, Scope: check.Scope, TargetRoot: check.InstallRoot,
				Mode: mode, Force: options.Force, RequireFull: requireFull,
				AllowSkillsOnly: options.AllowSkillsOnly, PruneShadowed: options.PruneShadowed,
				MachineRoleDemotion: role == installunit.RuntimeSkillsOnlyShadow && slices.Contains(check.RuntimePruneScopes, check.Scope),
				CodexHooks:          codexPolicy, AllowTrackedCodexHooks: options.AllowTrackedCodexHooks, CodexProjectCompanion: check.CodexProjectCompanion,
				CodexSharedProject:  check.Tool == "codex" && check.Scope == "global" && codexProjectCompanions[unit.ProjectPath],
				CodexHookRetirement: check.CodexHookRetirement,
				CodexLegacyRepair:   options.CodexLegacyRepair,
				RuntimeRole:         role, RuntimeOwnerScope: check.RuntimeOwnerScope,
				Environment: environment, Now: options.Now, MachineDSHLoose: check.DSHLooseSkills,
			}})
		}
		// A recovered absence can explain this project's blocked plan while
		// its other tools remain ready. Each conflicting tool must still prove
		// its own restoration before any participant writes.
		if !unit.Ready && !unitRestoredCandidate {
			return nil, nil, errors.New("selected installation unit is not ready and has no authenticated-restoration candidate")
		}
		restoredCandidateSeen = restoredCandidateSeen || unitRestoredCandidate
	}
	if !plan.Ready && !restoredCandidateSeen {
		return nil, nil, errors.New("machine installation preflight is blocked; no participant was applied")
	}
	for _, demotion := range requests {
		if demotion.codexHookRetirement {
			matching := 0
			for _, peer := range requests {
				if peer.project == demotion.project && peer.options.Tool == "codex" && peer.options.Scope == "global" &&
					(peer.options.CodexHooks == "native" || peer.options.CodexHooks == "auto") {
					matching++
				}
			}
			if matching != 1 {
				return nil, nil, ErrUnsupported
			}
		}
		if !demotion.options.MachineRoleDemotion {
			continue
		}
		toolCount, owners := 0, 0
		for _, peer := range requests {
			if peer.options.Tool != demotion.options.Tool {
				continue
			}
			toolCount++
			if peer.project == demotion.project && peer.options.Scope == demotion.options.RuntimeOwnerScope &&
				peer.options.RuntimeRole == installunit.RuntimeEffective {
				owners++
			}
		}
		if !options.Existing || !options.PruneShadowed || options.Mode != "copy" ||
			!slices.Contains([]string{"opencode", "pi", "cursor"}, demotion.options.Tool) || toolCount != 2 || owners != 1 {
			return nil, nil, errors.New("runtime ownership change requires both original installation scopes in one machine request")
		}
	}
	// Retire the exact previous runtime before publishing its replacement.
	// Other shadow producers follow their already selected effective runtime.
	slices.SortStableFunc(requests, func(a, b unitRequest) int {
		if a.codexHookRetirement != b.codexHookRetirement {
			if a.codexHookRetirement {
				return -1
			}
			return 1
		}
		if a.options.MachineRoleDemotion != b.options.MachineRoleDemotion {
			if a.options.MachineRoleDemotion {
				return -1
			}
			return 1
		}
		aShadow := a.options.RuntimeRole == installunit.RuntimeSkillsOnlyShadow
		bShadow := b.options.RuntimeRole == installunit.RuntimeSkillsOnlyShadow
		if aShadow == bShadow {
			return 0
		}
		if aShadow {
			return 1
		}
		return -1
	})
	return requests, governance, nil
}

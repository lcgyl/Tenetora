package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/githooks"
	governanceengine "github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Execute runs the admitted same-source participant chain. The plan is rebuilt
// under the machine lease; only retained producer captures authorize writes.
// No JSON or caller-supplied path can reconstruct a participant after restart.
func Execute(ctx context.Context, request Request) (result Result, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			result.Status = "PARTIAL"
			result.RecoveryRequired = true
			returned = errors.Join(returned, err)
			result.Error = FailureDiagnostic(returned)
		}
	}()
	o := request.Options
	result = Result{Format: Format, Action: o.Action, Status: "BLOCKED", Units: []UnitOutcome{}}
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	fail := func(err error) error {
		if err != nil {
			result.Error = inputguard.RedactOutput(err.Error())
		}
		return err
	}
	defer func() {
		if returned != nil {
			result.Error = FailureDiagnostic(returned)
			if result.Status == "FULL" || result.Status == "PENDING_TRUST" {
				result.Status = "PARTIAL"
			}
		}
	}()
	if o.DryRun || o.Action != "install" && o.Action != "update" || o.Now.IsZero() {
		return result, fail(ErrUnsupported)
	}
	if !request.Now.IsZero() && request.Now != o.Now {
		return result, fail(errors.New("machine clock differs from selected observation"))
	}
	// The persisted request and its plan must describe the same project.
	// The CLI's default "." and relative --path values are resolved before
	// restart matching and before sealing any machine control records.
	root, err := installregistry.NormalizePath(o.Root, o.Homes.UserHome)
	if err != nil {
		return result, fail(err)
	}
	o.Root = root
	request.Options = o
	if o.CodexLegacyRepair {
		if err := checkCodexRepairScope(o); err != nil {
			return result, fail(err)
		}
	}
	if !request.skipRecovery {
		prior, handled, err := recoverPendingMachine(ctx, request)
		if err != nil {
			return prior, err
		}
		if handled {
			if o.CodexLegacyRepair && prior.Decision == "applied" && prior.Durable && !prior.RecoveryRequired {
				return prior, nil
			}
			if request.upgrade != nil && (prior.Action == "upgrade" || request.upgrade.fresh && prior.Action == "install") &&
				(prior.ActivationDeferred || prior.Decision == "applied" && !prior.RecoveryRequired) {
				return prior, nil
			}
			// A settled previous operation is not proof that the new request
			// is satisfied. Re-enter the ordinary path once, with fresh plan,
			// captures and verification under a new operation identity.
			request.skipRecovery = true
			current, err := Execute(ctx, request)
			current.RecoveredOperation = &RecoveredOperation{OperationID: prior.OperationID, Decision: prior.Decision, Committed: prior.Committed, Durable: prior.Durable, ContainersPreserved: true}
			return current, err
		}
	}
	if request.upgrade != nil && request.upgrade.nativeCaller {
		return result, fail(ErrRecovery)
	}
	if o.CodexLegacyRepair {
		assessment, err := AssessCodexRepair(ctx, o)
		if err != nil || assessment.Status == "blocked" {
			return result, fail(errors.Join(err, errors.New(assessment.Reason)))
		}
		if !assessment.Recoverable() {
			result.Status, result.ReadOnly = "CURRENT", true
			return result, nil
		}
	}
	buildPlan := installplan.Build
	if request.upgrade != nil && !request.upgrade.fresh && request.upgrade.expandedDSH {
		if request.upgrade.reservedPlan != nil {
			buildPlan = func(ctx context.Context, options installplan.Options) (installplan.Plan, error) {
				return installplan.BuildReservedUpgrade(ctx, options, *request.upgrade.reservedPlan)
			}
		} else {
			buildPlan = installplan.BuildUpgrade
		}
	}
	plan, err := buildPlan(ctx, o)
	if err != nil {
		return result, fail(err)
	}
	result.SurfaceCount, result.GovernanceCount, result.ProjectCount = plan.SurfaceCount, plan.GovernanceCount, plan.ProjectCount
	result.StaleProjects = append([]string(nil), plan.StaleProjects...)
	requests, gov, err := selectUnitRequests(o, plan)
	if err != nil {
		return result, fail(err)
	}
	if request.upgrade != nil {
		if err := checkUpgradeScope(requests, gov); err != nil {
			return result, fail(err)
		}
		for n := range requests {
			if !request.upgrade.fresh {
				requests[n].options.MachineUpgrade = request.upgrade.source
			}
		}
		if !request.upgrade.fresh {
			result.Action = "upgrade"
		}
	}
	result.GovernanceCount = len(gov)
	source, err := installownership.Inspect(ctx, installownership.Options{Home: o.Homes.RuntimeHome})
	if err != nil {
		return result, fail(err)
	}
	defer func() { returned = errors.Join(returned, source.Close()) }()
	if !source.RuntimeResourcesVerified || !source.SnapshotAvailable {
		return result, fail(errors.New("machine requires a verified existing native runtime"))
	}
	if len(requests) == 0 || request.ExpectedRuntimeManifest != "" {
		// Surface producers normally check the executing binary. A keep-only
		// request still writes machine control and registry records. An explicit
		// bootstrap pin also applies to every coordinated surface request.
		if err := verifyInstallationExecutor(ctx, source, request); err != nil {
			return result, fail(fmt.Errorf("machine requires the active runtime binary: %w", err))
		}
	}
	runtimeTarget, err := installcoord.Capture(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return result, fail(err)
	}
	defer func() { returned = errors.Join(returned, runtimeTarget.Close()) }()
	participants := []*installunit.MachineParticipant{}
	governance := []*governanceKeep{}
	excludes := []*gitExclude{}
	allExcludes := []*gitExclude{}
	var registry *installregistry.MachineRegistry
	var lease *installcoord.Lease
	var journal *machineJournal
	var reservation *upgradeReservation
	var pathBefore *clipath.MachineBefore
	var hookCaptures []upgradeHookCapture
	var codexRepair *codexRepairBefore
	defer func() {
		// Producer recovery inputs borrow the machine control store. Release
		// producers while both the journal and outer exclusion are still live.
		var closeErr error
		for n := len(allExcludes) - 1; n >= 0; n-- {
			closeErr = errors.Join(closeErr, allExcludes[n].close())
		}
		for n := len(participants) - 1; n >= 0; n-- {
			closeErr = errors.Join(closeErr, participants[n].Close())
		}
		for n := len(governance) - 1; n >= 0; n-- {
			closeErr = errors.Join(closeErr, governance[n].close())
		}
		if registry != nil {
			closeErr = errors.Join(closeErr, registry.Close())
		}
		closeErr = errors.Join(closeErr, journal.close())
		for _, hook := range hookCaptures {
			closeErr = errors.Join(closeErr, hook.before.Close())
		}
		closeErr = errors.Join(closeErr, reservation.close())
		if lease != nil {
			closeErr = errors.Join(closeErr, lease.Close())
		}
		if closeErr != nil && result.Committed {
			result.RecoveryRequired = true
		}
		returned = errors.Join(returned, closeErr)
	}()
	targets := []*installcoord.Target{}
	snapshots := []privateSnapshot{}
	governanceRegistrations := make([]installregistry.ProjectRegistration, 0, len(gov))
	sourceRaw, err := json.Marshal(source)
	if err != nil {
		return result, fail(err)
	}
	snapshots = append(snapshots, privateSnapshot{Key: "runtime-source", Kind: "source", Payload: sourceRaw})
	for _, r := range requests {
		p, e := installunit.CaptureMachine(ctx, r.options)
		if errors.Is(e, installunit.ErrUnsupported) {
			return result, fail(fmt.Errorf("%w: the selected surface requires an unsupported installation layout or mode", ErrUnsupported))
		}
		if e != nil {
			return result, fail(e)
		}
		participants = append(participants, p)
		if r.dshUnitID != "" {
			facts := p.BeforeFacts()
			if facts.UnitID != r.dshUnitID || facts.CurrentReceiptSHA256 == "" {
				return result, fail(installunit.ErrDSHMachineUpgradeScope)
			}
		}
		if r.requiresRestoredAbsence {
			restored, e := p.IsRestoredAbsent(ctx)
			if e != nil || !restored {
				return result, fail(errors.Join(errors.New("conflicting surface is not an authenticated absence restoration"), e))
			}
		}
		targets = append(targets, p.Targets()...)
		raw, e := p.EncodeBefore()
		if e != nil {
			return result, fail(e)
		}
		snapshots = append(snapshots, privateSnapshot{Key: r.key, Kind: "surface", Payload: raw})
		result.Units = append(result.Units, UnitOutcome{Key: r.key, Kind: "surface", Project: r.project, Status: "BLOCKED"})
	}
	allExcludes, err = selectGitExcludes(ctx, requests)
	if err != nil {
		return result, fail(err)
	}
	for _, unit := range gov {
		exclude, e := gitExcludeForGovernance(ctx, unit.ProjectPath, allExcludes)
		if e != nil {
			return result, fail(e)
		}
		p, e := captureGovernanceKeep(ctx, unit, o.Homes.RuntimeHome, o.Now, exclude.governancePolicy())
		if e != nil {
			return result, fail(e)
		}
		governance = append(governance, p)
		if p.input.MigratesGitPolicy() {
			if exclude.delegated != nil {
				return result, fail(errors.New("Git exclude has multiple legacy governance writers"))
			}
			exclude.delegated = p.input
		}
		targets = append(targets, p.target)
		raw, e := p.input.EncodeBefore()
		if e != nil {
			return result, fail(e)
		}
		snapshots = append(snapshots, privateSnapshot{Key: governanceKey(unit), Kind: "governance-keep", Payload: raw})
		governanceRegistrations = append(governanceRegistrations, governanceRegistration(unit, p.input.RegistrationClassification()))
		result.Units = append(result.Units, UnitOutcome{Key: governanceKey(unit), Kind: "governance", Project: unit.ProjectPath, Status: "BLOCKED"})
	}
	for _, exclude := range allExcludes {
		targets = append(targets, exclude.target)
		if exclude.delegated != nil {
			continue
		}
		excludes = append(excludes, exclude)
		snapshot, err := exclude.snapshot()
		if err != nil {
			return result, fail(err)
		}
		snapshots = append(snapshots, snapshot)
		result.GitExcludes = append(result.GitExcludes, GitExcludeOutcome{Repository: exclude.before.Rules[0].Repository, Status: "BLOCKED"})
	}
	registry, err = installregistry.CaptureMachineRegistry(ctx, installregistry.Options{Homes: o.Homes, ExpectedRevision: &plan.RegistryRevision, BeforeCommit: func(ctx context.Context) error {
		return checkGovernanceKeeps(ctx, governance)
	}})
	if err != nil {
		return result, fail(err)
	}
	registryRaw, err := registry.EncodeBefore()
	if err != nil {
		return result, fail(err)
	}
	snapshots = append(snapshots, privateSnapshot{Key: "registry", Kind: "registry", Payload: registryRaw})
	if o.CodexLegacyRepair {
		if len(requests) != 1 || len(gov) != 0 || requests[0].options.TargetRoot != codexRepairProfile(o) {
			return result, fail(errors.New("Codex registration repair selected an unexpected installation target"))
		}
		before, err := captureCodexRepair(ctx, o)
		if err != nil {
			return result, fail(err)
		}
		codexRepair = &before
		snapshot, err := before.snapshot()
		if err != nil {
			return result, fail(err)
		}
		snapshots = slices.Insert(snapshots, len(snapshots)-1, snapshot)
	}
	targets = append(targets, registry.Target())
	lease, err = installcoord.Open(ctx, runtimeTarget, targets)
	if err != nil {
		return result, fail(err)
	}
	if err := lease.CheckMaintenance(ctx); err != nil {
		return result, fail(err)
	}
	reservation, err = authorizeUpgrade(ctx, lease, request)
	if err != nil {
		result.RecoveryRequired = true
		return result, fail(err)
	}
	if reservation != nil {
		if completed, found, err := completedUpgrade(ctx, lease, reservation, request); found {
			return completed, err
		}
		if err := reservation.checkOriginalRuntime(source); err != nil {
			return result, fail(err)
		}
		if err := checkSharedRuntimeScope(ctx, o, requests); err != nil {
			return result, fail(err)
		}
		target := reservation.identity
		command := filepath.Join(o.Homes.RuntimeHome, "releases", target.TargetVersion+"-"+target.TargetManifest, "bin", "tenetora")
		if runtime.GOOS == "windows" {
			command += ".exe"
		}
		hookProjects := upgradeHookProjects(o, plan)
		if request.upgrade.legacyWindowsHooks {
			// The existing Windows launcher reads the activation journal
			// before handing off to the new executable.
			hookProjects = hookProjects[:1]
		}
		hookCaptures, snapshots, err = captureUpgradeHooks(ctx, o, hookProjects, gov, governance, len(participants), snapshots, command, target.TargetBinary)
		if err != nil {
			return result, fail(err)
		}
		if reservation.identity.MaintainPATH {
			before, err := clipath.CaptureMachine(ctx, clipath.Options{Home: o.Homes.RuntimeHome,
				UserHome: o.Homes.UserHome, Shell: reservation.identity.Shell})
			if err != nil {
				return result, fail(err)
			}
			pathBefore = &before
			raw, err := json.Marshal(before)
			if err != nil {
				return result, fail(err)
			}
			snapshots = slices.Insert(snapshots, len(snapshots)-1, privateSnapshot{Key: "upgrade-path", Kind: "upgrade-path", Payload: raw})
		}
	}
	checked, err := installownership.Revalidate(ctx, installownership.Options{Home: o.Homes.RuntimeHome}, source.Snapshot)
	if err != nil {
		return result, fail(err)
	}
	if err := checked.Close(); err != nil {
		return result, fail(err)
	}
	refreshed, err := buildPlan(ctx, o)
	if err != nil {
		return result, fail(err)
	}
	refreshedRequests, refreshedGov, err := selectUnitRequests(o, refreshed)
	if err != nil {
		return result, fail(err)
	}
	if request.upgrade != nil && !request.upgrade.fresh {
		for n := range refreshedRequests {
			refreshedRequests[n].options.MachineUpgrade = request.upgrade.source
		}
	}
	if !reflect.DeepEqual(requests, refreshedRequests) || !reflect.DeepEqual(gov, refreshedGov) || refreshed.RegistryRevision != plan.RegistryRevision {
		return result, fail(errors.New("selected machine plan changed while waiting for exclusion"))
	}
	for _, p := range participants {
		if err := p.Check(ctx); err != nil {
			return result, fail(err)
		}
	}
	if err := registry.Check(ctx); err != nil {
		return result, fail(err)
	}
	if err := checkGovernanceKeeps(ctx, governance); err != nil {
		return result, fail(err)
	}
	for _, exclude := range allExcludes {
		if err := exclude.checkBefore(ctx, true); err != nil {
			return result, fail(err)
		}
	}
	intent := machineIntent{Format: machineIntentFormat, Request: recoveryRequest(o), Plan: plan}
	journal, err = createJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), intent, snapshots, lease.CheckControlPath)
	if err != nil {
		if errors.Is(err, ErrRecovery) {
			result.RecoveryRequired = true
			result.RecoveryPath = filepath.Join(filepath.Dir(o.Homes.RuntimeHome), lease.ControlPrefix()+"active.json")
		}
		return result, fail(err)
	}
	for n, participant := range participants {
		if err := participant.BindMachineBefore(ctx, lease.ControlStore(), journal.snapshots[n+1].Proof, journal.id, lease.CheckControlPath); err != nil {
			return result, fail(err)
		}
	}
	journal.checkpoint = request.Checkpoint
	result.OperationID = journal.id
	result.RecoveryPath = filepath.Join(filepath.Dir(o.Homes.RuntimeHome), journal.prefix+"active.json")
	if err := journal.activate(ctx); err != nil {
		result.RecoveryRequired = true
		return result, fail(err)
	}
	active := true
	activationIssued := false
	var activation upgradeActivationGrant
	businessAttempted := false
	// Failure handling uses the same live producer-issued outputs, in reverse
	// order, under retained old producer locks. All compensators are attempted.
	defer func() {
		if returned == nil {
			return
		}
		if activationIssued || result.Committed && result.Decision == "applied" || journal.terminalReferenceEscaped {
			result.RecoveryRequired = true
			return
		}
		recoveryTimeout := machineRecoveryBudget
		if request.recoveryTimeout != 0 {
			recoveryTimeout = request.recoveryTimeout
		}
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryTimeout)
		defer cancel()
		result.Compensation.Attempted = businessAttempted
		compErr := error(nil)
		registryComp, e := registry.Compensate(recoveryCtx)
		compErr = errors.Join(compErr, e)
		_ = registryComp
		allCommitted, allDurable := true, true
		codexCacheChanged := false
		if codexRepair != nil {
			var err error
			codexCacheChanged, err = codexRepair.restoreCaches(recoveryCtx, journal.id)
			if err != nil {
				allCommitted, allDurable = false, false
				compErr = errors.Join(compErr, err)
			}
		}
		pathChanged := false
		if pathBefore != nil && businessAttempted {
			restored, err := clipath.CompensateMachine(recoveryCtx, *pathBefore)
			pathChanged = restored.Changed || result.PATH != nil && result.PATH.Changed
			if restored.OperationID != "" {
				result.PATH = &restored
			}
			if err != nil {
				allCommitted, allDurable = false, false
			}
			compErr = errors.Join(compErr, err)
		}
		if businessAttempted {
			for n := len(hookCaptures) - 1; n >= 0; n-- {
				hook := hookCaptures[n]
				if err := (upgradeHookProjection{Project: hook.project,
					MachineHookProjection: githooks.MachineHookProjection{Before: journal.snapshots[hook.index].Proof}}).compensate(recoveryCtx, o, lease.ControlStore()); err != nil {
					allCommitted, allDurable = false, false
					compErr = errors.Join(compErr, err)
				}
			}
		}
		excludesChanged := false
		for n := len(excludes) - 1; n >= 0; n-- {
			restored, err := excludes[n].compensate(recoveryCtx, journal)
			out := &result.GitExcludes[n]
			out.Changed = out.Changed || restored
			out.Compensated = out.Changed && err == nil
			out.RecoveryRequired = err != nil
			excludesChanged = excludesChanged || out.Changed
			if out.Changed && err != nil {
				allCommitted, allDurable = false, false
			}
			if out.Compensated {
				out.Status = "COMPENSATED"
			}
			compErr = errors.Join(compErr, err)
		}
		for n := len(governance) - 1; n >= 0; n-- {
			p := governance[n]
			u := &result.Units[len(participants)+n]
			restored, err := p.input.CompensateNormalization(recoveryCtx)
			compErr = errors.Join(compErr, err)
			u.Status, u.ValidatedKeep = "BLOCKED", false
			u.Compensated = restored && err == nil
			u.CompensationCommitted, u.CompensationDurable = u.Compensated, u.Compensated
			u.RecoveryRequired = err != nil
			if u.Changed && !u.Compensated {
				allCommitted, allDurable = false, false
			}
			if u.Compensated {
				u.GovernanceStatus = "rolled-back"
			}
		}
		for n := len(participants) - 1; n >= 0; n-- {
			out, e := participants[n].Compensate(recoveryCtx)
			compErr = errors.Join(compErr, e)
			u := &result.Units[n]
			u.Compensated = out.Compensated
			u.CompensationCommitted, u.CompensationDurable = out.CompensationCommitted, out.CompensationDurable
			u.RecoveryRequired = out.Result.RecoveryRequired
			if u.RecoveryRequired {
				compErr = errors.Join(compErr, errors.New("unit retains an unfinished producer recovery scene"))
			}
			if u.TargetPreparation != nil && len(u.TargetPreparation.Uncertain) > 0 {
				compErr = errors.Join(compErr, errors.New("unit target preparation has an unproven retained scene"))
			}
			if u.Changed {
				allCommitted = allCommitted && out.CompensationCommitted
				allDurable = allDurable && out.CompensationDurable
				if !out.Compensated {
					compErr = errors.Join(compErr, errors.New("changed unit compensation is unconfirmed"))
				}
			}
		}
		facts, e := registry.Facts()
		compErr = errors.Join(compErr, e)
		result.Registry = &facts
		if len(facts.Uncertain) != 0 || facts.Preparation != nil && len(facts.Preparation.Uncertain) != 0 {
			compErr = errors.Join(compErr, errors.New("registry preparation has an unqualified retained scene"))
		}
		if facts.OperationCommitted && !facts.Compensated {
			compErr = errors.Join(compErr, errors.New("registry compensation is unconfirmed"))
		}
		hadChange := facts.OperationCommitted || excludesChanged || pathChanged || codexCacheChanged
		for _, u := range result.Units {
			hadChange = hadChange || u.Changed
		}
		result.Compensation.Committed = hadChange && allCommitted && (!facts.OperationCommitted || facts.Restoration.Committed)
		result.Compensation.Durable = hadChange && allDurable && (!facts.OperationCommitted || facts.Restoration.Durable)
		restoringUpgrade := reservation != nil && !reservation.identity.Fresh
		if compErr == nil && active {
			compErr = journal.append(recoveryCtx, "compensation-verified", result.Units)
			if compErr == nil {
				var checks []func() error
				if restoringUpgrade {
					checks = append(checks, func() error {
						return qualifyUpgradeRollback(recoveryCtx, o.Homes.RuntimeHome, reservation)
					})
				}
				result.Decision = "compensated"
				result.Committed, result.Durable, compErr = journal.decide(recoveryCtx, "compensated", checks...)
			}
			if compErr == nil {
				for _, exclude := range excludes {
					compErr = errors.Join(compErr, exclude.cleanup(recoveryCtx))
				}
			}
			if compErr == nil {
				compErr = journal.settle(recoveryCtx)
			}
			if compErr == nil && restoringUpgrade {
				compErr = settleCompensatedUpgrade(recoveryCtx, o.Homes.RuntimeHome, reservation)
			}
		}
		if compErr == nil {
			result.RecoveryPath = ""
		}
		result.RecoveryRequired = compErr != nil
		result.Compensation.RecoveryRequired = compErr != nil
		if compErr != nil {
			result.Compensation.Error = inputguard.RedactOutput(compErr.Error())
		}
		result.Status, result.ChangedUnits = aggregateStatus(result.Units, false)
		if result.Status == "FULL" || result.Status == "PENDING_TRUST" {
			if result.ChangedUnits > 0 {
				result.Status = "PARTIAL"
			} else {
				result.Status = "BLOCKED"
			}
		}
		returned = errors.Join(returned, compErr)
	}()
	checkpoint := func(phase string) error {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			return err
		}
		if err := lease.Check(ctx); err != nil {
			return err
		}
		if err := journal.check(ctx); err != nil {
			return err
		}
		if request.Checkpoint != nil {
			if err := request.Checkpoint(ctx, phase); err != nil {
				return err
			}
		}
		return environmentstatus.SDKQueryRecovery(ctx)
	}
	if err := checkpoint("before-registry-preparation"); err != nil {
		return result, fail(err)
	}
	businessAttempted = true
	if err := registry.Prepare(ctx, lease); err != nil {
		return result, fail(err)
	}
	projects, globals := registryScopes(requests, governanceRegistrations)
	registrySource := source.Identity.SourceSHA256
	if reservation != nil {
		registrySource = reservation.identity.TargetSourceSHA
	}
	registryExpected := installregistry.MachineRegistryRecoveryOptions{Projects: projects, Globals: globals, Now: o.Now, SourceSHA256: registrySource}
	registryRef, err := registry.PrepareRecovery(ctx, lease, lease.ControlStore(), journal.snapshots[len(journal.snapshots)-1].Proof, journal.recordPath("registry-control.jsonl"), registryExpected)
	if err != nil {
		return result, fail(err)
	}
	if err := journal.append(ctx, "registry-recovery-ready", registryRef); err != nil {
		return result, fail(err)
	}
	if codexRepair != nil {
		backup, err := codexRepair.backupConfig(ctx, journal)
		result.CodexRepair = &backup
		if err != nil {
			return result, fail(err)
		}
	}
	for n, p := range participants {
		if err := checkpoint(fmt.Sprintf("before-unit:%d", n)); err != nil {
			return result, fail(err)
		}
		out, e := p.ApplyWithPreparation(ctx, lease, func(auxiliary string, proof safeio.EmptyDirectoryProof) error {
			return journal.append(ctx, "unit-namespace-issued", unitNamespaceEvent{Key: requests[n].key, Auxiliary: auxiliary, Proof: proof})
		}, func() error {
			return checkpoint(fmt.Sprintf("after-unit-namespace:%d", n))
		})
		u := &result.Units[n]
		u.TargetPreparation = out.TargetPreparation
		u.UnitPreparation = out.UnitPreparation
		u.Status = out.Result.Status
		u.Result = out.Result
		u.Result.Error = inputguard.RedactOutput(u.Result.Error)
		u.Changed = out.Changed
		u.FreshDurabilityConfirmed = out.FreshDurabilityConfirmed
		u.PriorCommitObserved = out.PriorCommitObserved
		u.RecoveryRequired = out.Result.RecoveryRequired
		if e != nil {
			u.Error = inputguard.RedactOutput(e.Error())
			u.ReturnCode = 1
		}
		if recordErr := journal.append(ctx, "unit-observed", u); recordErr != nil {
			e = errors.Join(e, recordErr)
		}
		if e != nil {
			return result, fail(e)
		}
		if !confirmedMachineUnit(out.Result) {
			return result, fail(errors.New("unit did not confirm requested installation"))
		}
		if err := checkpoint(fmt.Sprintf("after-unit:%d", n)); err != nil {
			return result, fail(err)
		}
	}
	for _, p := range participants {
		if err := p.Finalize(ctx); err != nil {
			return result, fail(err)
		}
	}
	for n, p := range governance {
		u := &result.Units[len(participants)+n]
		proof := journal.snapshots[len(participants)+n+1].Proof
		if p.input.IsLegacyMigration() {
			if err := p.input.BindNormalizationControl(ctx, lease.ControlStore(), proof); err != nil {
				return result, fail(err)
			}
			id, err := p.prepareLegacyNamespace(ctx, lease)
			if err != nil {
				return result, fail(err)
			}
			if err := journal.append(ctx, "governance-namespace-prepared", governanceNamespaceEvent{Key: u.Key, NativeID: id}); err != nil {
				return result, fail(err)
			}
			if err := checkpoint(fmt.Sprintf("after-governance-namespace:%d", n)); err != nil {
				return result, fail(err)
			}
		}
		changed, err := p.input.ApplyNormalization(ctx, lease.ControlStore(), proof, func(preparation governanceengine.MachinePrivacyPreparation) error {
			return journal.append(ctx, "governance-privacy-issued", governancePrivacyEvent{Key: u.Key, Preparation: preparation})
		})
		if err != nil {
			u.Error, u.ReturnCode = inputguard.RedactOutput(err.Error()), 1
			return result, fail(err)
		}
		p.prepared, u.Changed = changed, changed
		if changed {
			u.Status, u.GovernanceStatus = "FULL", "prepared"
		} else {
			u.Status, u.ValidatedKeep = "READY", true
		}
		if err := journal.append(ctx, "unit-observed", u); err != nil {
			return result, fail(err)
		}
		if err := checkpoint(fmt.Sprintf("after-governance:%d", n)); err != nil {
			return result, fail(err)
		}
	}
	for n, exclude := range excludes {
		out, err := exclude.apply(ctx, journal)
		result.GitExcludes[n] = out
		if err != nil {
			return result, fail(err)
		}
		if err := checkpoint(fmt.Sprintf("after-git-exclude:%d", n)); err != nil {
			return result, fail(err)
		}
	}
	if err := checkpoint("before-registry"); err != nil {
		return result, fail(err)
	}
	_, err = registry.Apply(ctx, lease, projects, globals, o.Now)
	facts, factErr := registry.Facts()
	result.Registry = &facts
	if err = errors.Join(err, factErr); err != nil {
		return result, fail(err)
	}
	if err := journal.append(ctx, "registry-observed", facts); err != nil {
		return result, fail(err)
	}
	if err := checkpoint("after-registry"); err != nil {
		return result, fail(err)
	}
	if codexRepair != nil {
		if err := codexRepair.archiveCaches(ctx, journal.id, result.CodexRepair, checkpoint); err != nil {
			return result, fail(err)
		}
	}
	for _, p := range participants {
		if err := p.Finalize(ctx); err != nil {
			return result, fail(err)
		}
	}
	if err := registry.Check(ctx); err != nil {
		return result, fail(err)
	}
	if err := checkpoint("before-terminal"); err != nil {
		return result, fail(err)
	}
	if err := checkGovernanceKeeps(ctx, governance); err != nil {
		return result, fail(err)
	}
	for _, exclude := range excludes {
		if err := exclude.checkAfter(ctx); err != nil {
			return result, fail(err)
		}
	}
	result.Status, result.ChangedUnits = aggregateStatus(result.Units, false)
	if result.Status != "FULL" && result.Status != "PENDING_TRUST" {
		return result, fail(errors.New("machine aggregate did not satisfy requested scope"))
	}
	if reservation != nil {
		if pathBefore != nil {
			configured, err := clipath.ConfigureMachine(ctx, *pathBefore)
			result.PATH = &configured
			if err != nil {
				return result, fail(err)
			}
			if err := checkpoint("upgrade-after-path"); err != nil {
				return result, fail(err)
			}
		}
		hooks := make([]upgradeHookProjection, 0, len(hookCaptures))
		for n, hook := range hookCaptures {
			proof := journal.snapshots[hook.index].Proof
			status, err := hook.before.Apply(ctx, lease.ControlStore(), proof)
			result.recordUpgradeHook(o.Root, hook.project, status)
			if err != nil {
				return result, fail(fmt.Errorf("update Git Hooks for %s: %w", hook.project, err))
			}
			hooks = append(hooks, upgradeHookProjection{Project: hook.project,
				MachineHookProjection: githooks.MachineHookProjection{Before: proof, Result: status}})
			if err := checkpoint(fmt.Sprintf("upgrade-after-hook-project:%d", n)); err != nil {
				return result, fail(err)
			}
		}
		if len(hooks) != 0 {
			if err := checkpoint("upgrade-after-hooks"); err != nil {
				return result, fail(err)
			}
		}
		if request.upgrade.legacyWindowsHooks {
			result.ProjectHooks = nil
		}
		grant, err := issueUpgradeActivation(ctx, journal, reservation, request, participants, governance, registry, pathBefore, result, hooks, excludes)
		if err != nil {
			return result, fail(err)
		}
		activation = grant
		activationIssued = true
		if runtime.GOOS == "windows" && !reservation.identity.Fresh {
			result.ActivationDeferred = true
			result.RecoveryRequired, result.Status = true, "PARTIAL"
			return result, nil
		}
		if err := checkpoint("upgrade-before-activation"); err != nil {
			return result, fail(err)
		}
		activated, err := activateUpgrade(ctx, journal, reservation, request, grant)
		result.Activation = &activated
		if err != nil {
			return result, fail(err)
		}
		if err := checkpoint("upgrade-after-activation"); err != nil {
			return result, fail(err)
		}
		if err := journal.append(ctx, "upgrade-native-observed", activated); err != nil {
			return result, fail(err)
		}
	}
	result.Decision = "applied"
	result.Committed, result.Durable, err = journal.decide(ctx, "applied", func() error {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			return err
		}
		if reservation != nil {
			if err := checkUpgradeTerminal(ctx, reservation, request, activation); err != nil {
				return err
			}
		}
		if err := checkGovernanceKeeps(ctx, governance); err != nil {
			return err
		}
		for _, exclude := range excludes {
			if err := exclude.checkAfter(ctx); err != nil {
				return err
			}
		}
		return nil
	})
	// A known terminal commit is not rolled back because later reporting or
	// active-slot settlement failed. Its retained scene still requires recovery.
	if result.Committed {
		active = false
	}
	if err != nil {
		result.RecoveryRequired = true
		return result, fail(err)
	}
	if err = checkpoint("after-terminal"); err != nil {
		result.RecoveryRequired = true
		return result, fail(err)
	}
	for n, p := range governance {
		if !p.prepared {
			continue
		}
		if err := p.input.FinalizeNormalization(ctx); err != nil {
			result.RecoveryRequired = true
			u := &result.Units[len(participants)+n]
			u.RecoveryRequired, u.ReturnCode, u.Error = true, 1, inputguard.RedactOutput(err.Error())
			return result, fail(err)
		}
		result.Units[len(participants)+n].GovernanceStatus = "repaired"
		if p.input.IsLegacyMigration() {
			result.Units[len(participants)+n].GovernanceStatus = "migrated"
		}
	}
	for _, exclude := range excludes {
		if err := exclude.cleanup(ctx); err != nil {
			result.RecoveryRequired = true
			return result, fail(err)
		}
	}
	if reservation != nil {
		for _, hook := range activation.hookProjections(o.Root) {
			if err := hook.finalize(ctx, o, lease.ControlStore()); err != nil {
				result.RecoveryRequired = true
				return result, fail(err)
			}
		}
		if err := observeUpgradeCompletion(ctx, journal, reservation, result); err != nil {
			result.RecoveryRequired = true
			return result, fail(err)
		}
	}
	if err = journal.settle(ctx); err != nil {
		result.RecoveryRequired = true
		return result, fail(err)
	}
	if reservation != nil {
		if err := settleUpgradeReservation(ctx, reservation); err != nil {
			result.RecoveryRequired = true
			return result, fail(err)
		}
	}
	result.RecoveryPath = ""
	return result, nil
}

func registryScopes(requests []unitRequest, governance []installregistry.ProjectRegistration) ([]installregistry.ProjectRegistration, []string) {
	projects := []installregistry.ProjectRegistration{}
	globals := []string{}
	indices := map[string]int{}
	ensure := func(path string) int {
		if n, ok := indices[path]; ok {
			return n
		}
		n := len(projects)
		indices[path] = n
		projects = append(projects, installregistry.ProjectRegistration{Path: path, Surfaces: map[string][]string{}})
		return n
	}
	for _, request := range requests {
		if request.codexHookRetirement {
			continue
		}
		if request.options.Scope == "global" {
			if !slices.Contains(globals, request.options.Tool) {
				globals = append(globals, request.options.Tool)
			}
		} else {
			n := ensure(request.project)
			projects[n].Surfaces[request.options.Tool] = []string{"project"}
		}
	}
	for _, registration := range governance {
		n := ensure(registration.Path)
		projects[n].Governance = registration.Governance
	}
	return projects, globals
}

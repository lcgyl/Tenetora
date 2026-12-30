package installmachine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/clipath"
	governanceengine "github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type unitNamespaceEvent struct {
	Key       string                     `json:"key"`
	Auxiliary string                     `json:"auxiliary,omitempty"`
	Proof     safeio.EmptyDirectoryProof `json:"proof"`
}

// Pending reports whether the native machine journal has work to settle. It
// neither creates coordination files nor authorizes publishing any record.
func Pending(ctx context.Context, runtimeHome string) (_ bool, returned error) {
	target, err := installcoord.Capture(ctx, runtimeHome)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrNativeLockLineage) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	return pendingUnderLease(ctx, lease)
}

func pendingUnderLease(ctx context.Context, lease *installcoord.Lease) (bool, error) {
	upgrade, err := readUpgradeReservation(ctx, lease)
	if err != nil || upgrade != nil {
		return upgrade != nil, errors.Join(err, upgrade.close())
	}
	if runtimePending, runtimeErr := runtimePendingUnderLease(ctx, lease); runtimeErr != nil || runtimePending {
		return runtimePending, errors.Join(ErrRecovery, runtimeErr)
	}
	selected, err := selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	return selected != nil, errors.Join(err, selected.close())
}

// WithStandaloneLease holds the same runtime exclusion as the machine
// transaction until the single-surface command returns. Checking the journal
// only before acquiring that lease would leave a gap before the unit writes.
func WithStandaloneLeaseContext(ctx context.Context, homes installregistry.Homes, writeRoots []string, apply func(*installcoord.Lease) error) error {
	return withStandaloneLeaseMode(ctx, homes, writeRoots, func(lease *installcoord.Lease) error { return lease.CheckMaintenance(ctx) }, apply, false)
}

func WithRuntimeOwnerLease(ctx context.Context, homes installregistry.Homes, apply func(*installcoord.Lease) error) (returned error) {
	return withRuntimeOwnerTargetLease(ctx, homes, func(lease *installcoord.Lease, _ *installcoord.Target) error { return apply(lease) })
}

func withRuntimeOwnerTargetLease(ctx context.Context, homes installregistry.Homes, apply func(*installcoord.Lease, *installcoord.Target) error) (returned error) {
	target, err := installcoord.Capture(ctx, homes.RuntimeHome)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.Open(ctx, target, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	if err := lease.CheckMaintenance(ctx); err != nil {
		return err
	}
	if err := runtimeOwnerForeignCheck(ctx, lease); err != nil {
		return err
	}
	return errors.Join(apply(lease, target), lease.Check(ctx))
}

func WithStandaloneLease(ctx context.Context, homes installregistry.Homes, writeRoots []string, apply func() error) (returned error) {
	return withStandaloneLease(ctx, homes, writeRoots, func(lease *installcoord.Lease) error {
		return lease.CheckMaintenance(ctx)
	}, apply)
}

// WithMaintenanceLease keeps machine exclusion while an owning maintenance
// command verifies its own journal and any competing maintenance records.
func WithMaintenanceLease(ctx context.Context, homes installregistry.Homes, apply func() error) error {
	return withStandaloneLease(ctx, homes, nil, nil, apply)
}

// WithStandaloneLeaseForRemoval keeps the machine exclusion while a verified
// uninstall removes the captured runtime tree. The normal post-operation
// target identity check cannot run after an authorized removal, while each
// removed surface still performs its own immutable identity check.
func WithStandaloneLeaseForRemoval(ctx context.Context, homes installregistry.Homes, names []string, apply func(*installcoord.Lease) error) error {
	return withStandaloneLeaseMode(ctx, homes, nil, standalonePublicationRecovery(ctx, names), apply, true)
}

// RecoverStandalonePublications settles the caller's explicit file
// publications in the runtime parent while holding the machine lease. The
// machine journal is then checked normally before any new operation starts.
func RecoverStandalonePublications(ctx context.Context, homes installregistry.Homes, names []string) error {
	return withStandaloneLease(ctx, homes, nil, standalonePublicationRecovery(ctx, names), func() error { return nil })
}

func standalonePublicationRecovery(ctx context.Context, names []string) func(*installcoord.Lease) error {
	return func(lease *installcoord.Lease) error {
		for _, name := range names {
			if err := lease.CheckControlPath(ctx, name); err != nil {
				return err
			}
		}
		for _, name := range names {
			if _, err := lease.ControlStore().RecoverFixed(ctx, name); err != nil {
				return err
			}
		}
		return nil
	}
}

func captureRuntimeTarget(ctx context.Context, path string, removal bool) (*installcoord.Target, error) {
	if removal {
		return installcoord.CaptureForRemoval(ctx, path)
	}
	return installcoord.Capture(ctx, path)
}

func withStandaloneLease(ctx context.Context, homes installregistry.Homes, writeRoots []string, recoverPublications func(*installcoord.Lease) error, apply func() error) (returned error) {
	return withStandaloneLeaseMode(ctx, homes, writeRoots, recoverPublications, func(*installcoord.Lease) error { return apply() }, false)
}

func withStandaloneLeaseMode(ctx context.Context, homes installregistry.Homes, writeRoots []string, recoverPublications func(*installcoord.Lease) error, apply func(*installcoord.Lease) error, allowRuntimeRemoval bool) (returned error) {
	runtimeTarget, err := captureRuntimeTarget(ctx, homes.RuntimeHome, allowRuntimeRemoval)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := runtimeTarget.Close(); closeErr != nil {
			returned = errors.Join(returned, fmt.Errorf("runtime target close: %w", closeErr))
		}
	}()
	paths := make([]string, 0, len(writeRoots))
	for _, path := range writeRoots {
		selected, err := installregistry.NormalizePath(path, homes.UserHome)
		if err != nil {
			return err
		}
		paths = append(paths, selected)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	targets := make([]*installcoord.Target, 0, len(paths))
	defer func() {
		for _, target := range targets {
			returned = errors.Join(returned, target.Close())
		}
	}()
	for _, path := range paths {
		if slices.ContainsFunc(paths, func(parent string) bool {
			if parent == path {
				return false
			}
			relative, err := filepath.Rel(parent, path)
			return err == nil && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
		}) {
			continue
		}
		target, err := installcoord.Capture(ctx, path)
		if err != nil {
			return err
		}
		targets = append(targets, target)
	}
	lease, err := installcoord.Open(ctx, runtimeTarget, targets)
	if err != nil {
		if errors.Is(err, safeio.ErrNativeLockLineage) {
			return errors.Join(ErrRecovery, err)
		}
		return err
	}
	defer func() {
		if allowRuntimeRemoval {
			if closeErr := lease.CloseForRemoval(); closeErr != nil {
				returned = errors.Join(returned, fmt.Errorf("removal lease close: %w", closeErr))
			}
			return
		}
		if closeErr := lease.Close(); closeErr != nil {
			returned = errors.Join(returned, fmt.Errorf("lease close: %w", closeErr))
		}
	}()
	if err := requireNoRuntimePending(ctx, lease); err != nil {
		return err
	}
	if recoverPublications != nil {
		if err := recoverPublications(lease); err != nil {
			return err
		}
	}
	pending, err := pendingUnderLease(ctx, lease)
	if err != nil || pending {
		return errors.Join(ErrRecovery, err)
	}
	resultErr := apply(lease)
	if allowRuntimeRemoval {
		return resultErr
	}
	return errors.Join(resultErr, lease.Check(ctx))
}

func recoverPendingMachine(ctx context.Context, request Request) (result Result, handled bool, returned error) {
	o := request.Options
	result = Result{Format: Format, Action: o.Action, Status: "BLOCKED", Units: []UnitOutcome{}, RecoveryRequired: true}
	defer func() {
		if returned != nil {
			result.Error = inputguard.RedactOutput(returned.Error())
			result.RecoveryRequired = true
			if result.Compensation.Attempted {
				result.Compensation.RecoveryRequired = true
				result.Compensation.Error = result.Error
			}
			if result.ChangedUnits > 0 || result.Committed {
				result.Status = "PARTIAL"
			}
		}
	}()
	runtimeTarget, err := installcoord.Capture(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return result, false, err
	}
	defer func() { returned = errors.Join(returned, runtimeTarget.Close()) }()
	facts, err := runtimeTarget.Facts()
	if err != nil {
		return result, false, err
	}
	if !facts.Present {
		return result, false, nil
	}
	lease, err := installcoord.OpenExisting(ctx, runtimeTarget, nil)
	if err != nil {
		if errors.Is(err, safeio.ErrNativeLockLineage) {
			return result, true, err
		}
		if errors.Is(err, fs.ErrNotExist) {
			return result, false, nil
		}
		return result, false, err
	}
	if err := lease.CheckMaintenance(ctx); err != nil {
		return result, true, errors.Join(err, lease.Close())
	}
	reservation, err := authorizeUpgrade(ctx, lease, request)
	if err != nil {
		return result, true, errors.Join(err, lease.Close())
	}
	defer func() { returned = errors.Join(returned, reservation.close()) }()
	if reservation != nil && request.upgrade.expandedDSH {
		plan := reservation.selected.intent.Plan
		request.upgrade.reservedPlan = &plan
	}
	var selected *restartJournal
	var registry *installregistry.MachineRegistry
	var registryTarget *installcoord.Target
	units := []*installunit.MachineRestart{}
	normalizations := make([]*governanceengine.MachineKeep, 0)
	governanceOutcomes := make([]UnitOutcome, 0)
	excludes := []*gitExclude{}
	var pathBefore *clipath.MachineBefore
	var codexRepair *codexRepairBefore
	namespaceOnly := []*installcoord.Target{}
	defer func() {
		// Every borrowed control input remains live until its producers close.
		for n := len(excludes) - 1; n >= 0; n-- {
			returned = errors.Join(returned, excludes[n].close())
		}
		for n := len(normalizations) - 1; n >= 0; n-- {
			returned = errors.Join(returned, normalizations[n].Close())
		}
		for n := len(units) - 1; n >= 0; n-- {
			returned = errors.Join(returned, units[n].Close())
		}
		for n := len(namespaceOnly) - 1; n >= 0; n-- {
			returned = errors.Join(returned, namespaceOnly[n].Close())
		}
		if registry != nil {
			returned = errors.Join(returned, registry.Close())
		}
		if registryTarget != nil {
			returned = errors.Join(returned, registryTarget.Close())
		}
		returned = errors.Join(returned, selected.close(), lease.Close())
	}()
	selected, err = selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	if selected == nil && reservation != nil && err == nil {
		if completed, found, err := completedUpgrade(ctx, lease, reservation, request); found {
			return completed, true, err
		}
	}
	if err != nil || selected == nil {
		return result, err != nil, err
	}
	handled = true
	j := selected.journal
	j.checkpoint = request.Checkpoint
	result.OperationID = j.id
	result.RecoveryPath = filepath.Join(filepath.Dir(o.Homes.RuntimeHome), j.slotName)
	if err := selected.intent.matchRequest(o); err != nil {
		return result, true, err
	}
	original, err := selected.intent.originalOptions(o)
	if err != nil {
		return result, true, err
	}
	requests, governance, err := selectUnitRequests(original, selected.intent.Plan)
	if err != nil || len(j.snapshots) < len(requests)+len(governance)+2 {
		return result, true, errors.Join(ErrRecovery, err)
	}
	hooks, err := recoverUpgradeHooks(original, selected.intent.Plan, j.snapshots)
	if err != nil || reservation == nil && len(hooks) != 0 {
		return result, true, errors.Join(ErrRecovery, err)
	}
	for n := range requests {
		if request.upgrade != nil && !request.upgrade.fresh {
			requests[n].options.MachineUpgrade = request.upgrade.source
		}
	}
	result.SurfaceCount, result.GovernanceCount, result.ProjectCount = selected.intent.Plan.SurfaceCount, len(governance), selected.intent.Plan.ProjectCount
	if j.snapshots[0].Key != "runtime-source" || j.snapshots[0].Kind != "source" || j.snapshots[len(j.snapshots)-1].Key != "registry" || j.snapshots[len(j.snapshots)-1].Kind != "registry" {
		return result, true, ErrRecovery
	}
	grant, err := activationGrant(selected.events)
	if err != nil {
		return result, true, err
	}
	if grant != nil {
		resolved, err := resumeUpgradeActivation(ctx, selected, reservation, request, result, *grant)
		return resolved, true, err
	}
	source, err := installownership.Inspect(ctx, installownership.Options{Home: o.Homes.RuntimeHome})
	if err != nil {
		return result, true, err
	}
	defer func() { returned = errors.Join(returned, source.Close()) }()
	raw, sourceInput, err := lease.ControlStore().SelectPublicationInput(ctx, j.snapshots[0].Proof, j.snapshots[0].Path, 16*strictjson.MaxBytes)
	if err != nil {
		return result, true, err
	}
	defer func() { returned = errors.Join(returned, sourceInput.Close()) }()
	var beforeSource installownership.Report
	if strictjson.DecodeBounded(raw, &beforeSource, 16*strictjson.MaxBytes) != nil || !source.RuntimeResourcesVerified || !source.SnapshotAvailable || !beforeSource.RuntimeResourcesVerified || source.Home != beforeSource.Home || source.HomeFingerprint != beforeSource.HomeFingerprint || !reflect.DeepEqual(source.Identity, beforeSource.Identity) || source.SnapshotSHA256 != beforeSource.SnapshotSHA256 {
		return result, true, errors.New("machine recovery source differs from the authenticated original source")
	}
	if err := verifyInstallationExecutor(ctx, source, request); err != nil {
		return result, true, fmt.Errorf("machine recovery requires the active runtime binary: %w", err)
	}
	var sourceCheckMu sync.Mutex
	sourceCheckValid := false
	checkSharedSource := func(checkCtx context.Context) error {
		sourceCheckMu.Lock()
		defer sourceCheckMu.Unlock()
		if sourceCheckValid {
			return nil
		}
		checked, checkErr := installownership.Revalidate(checkCtx, installownership.Options{Home: o.Homes.RuntimeHome}, source.Snapshot)
		if checkErr != nil {
			return checkErr
		}
		if closeErr := checked.Close(); closeErr != nil {
			return closeErr
		}
		sourceCheckValid = true
		return nil
	}
	for n := range requests {
		requests[n].options.MachineSourceReport = &source
		requests[n].options.MachineSourceCheck = checkSharedSource
	}
	// Recorded observed outcomes preserve known facts if a later selection or
	// original-input check fails. They do not authorize any restoration.
	privacyPreparations := make(map[string][]governanceengine.MachinePrivacyPreparation)
	governanceNamespaces := make(map[string]string)
	unitNamespaces := make(map[string]map[string]safeio.EmptyDirectoryProof)
	for _, event := range selected.events {
		if event.Phase == "unit-namespace-issued" {
			var selection unitNamespaceEvent
			if strictjson.Decode(event.Facts, &selection) != nil || selection.Key == "" ||
				selection.Proof.NativeID == "" || unitNamespaces[selection.Key][selection.Auxiliary].NativeID != "" {
				return result, true, ErrRecovery
			}
			if unitNamespaces[selection.Key] == nil {
				unitNamespaces[selection.Key] = make(map[string]safeio.EmptyDirectoryProof)
			}
			unitNamespaces[selection.Key][selection.Auxiliary] = selection.Proof
			continue
		}
		if event.Phase == "governance-namespace-prepared" {
			var selection governanceNamespaceEvent
			if strictjson.Decode(event.Facts, &selection) != nil || selection.Key == "" || selection.NativeID == "" ||
				governanceNamespaces[selection.Key] != "" {
				return result, true, ErrRecovery
			}
			governanceNamespaces[selection.Key] = selection.NativeID
			continue
		}
		if event.Phase == "governance-privacy-issued" {
			var issued governancePrivacyEvent
			if strictjson.Decode(event.Facts, &issued) != nil || issued.Key == "" {
				return result, true, ErrRecovery
			}
			privacyPreparations[issued.Key] = append(privacyPreparations[issued.Key], issued.Preparation)
			continue
		}
		if event.Phase != "unit-observed" {
			continue
		}
		var observed UnitOutcome
		if strictjson.Decode(event.Facts, &observed) != nil {
			return result, true, ErrRecovery
		}
		observed.FreshDurabilityConfirmed = false
		observed.PriorCommitObserved = observed.Result.OperationCommitted
		observed.Error = inputguard.RedactOutput(observed.Error)
		observed.Result.Error = inputguard.RedactOutput(observed.Result.Error)
		result.Units = append(result.Units, observed)
		if observed.Changed {
			result.ChangedUnits++
		}
	}
	if selected.terminal != nil {
		// Preserve this already public decision even if a later namespace or
		// control check refuses. It is never compensation authority.
		result.Decision, result.Committed = selected.terminal.Decision, true
	}
	targets := []*installcoord.Target{}
	for n, unit := range requests {
		ref := j.snapshots[n+1]
		if ref.Key != unit.key || ref.Kind != "surface" {
			return result, true, ErrRecovery
		}
		if selected.terminal != nil {
			// Completed business is not reselected for restoration. Its current
			// namespace is still qualified against every control filename; the
			// subsequent fresh request verifies actual installation resources.
			target, err := installcoord.Capture(ctx, unit.options.TargetRoot)
			if err != nil {
				return result, true, err
			}
			namespaceOnly = append(namespaceOnly, target)
			targets = append(targets, target)
			continue
		}
		namespaces := unitNamespaces[unit.key]
		delete(unitNamespaces, unit.key)
		var primary *safeio.EmptyDirectoryProof
		if issued, ok := namespaces[""]; ok {
			primary = &issued
			delete(namespaces, "")
		}
		participant, err := installunit.SelectMachineRestartWithNamespaces(ctx, unit.options, lease.ControlStore(), ref.Proof, primary, namespaces)
		if err != nil {
			var known interface {
				MachineRestartOutcome() installunit.MachineOutcome
			}
			if errors.As(err, &known) {
				outcome := known.MachineRestartOutcome()
				u := machineRestartUnit(unit, outcome)
				u.RecoveryRequired, u.ReturnCode, u.Error = true, 1, inputguard.RedactOutput(err.Error())
				found := false
				for n, old := range result.Units {
					if old.Key == unit.key {
						u.Result.OperationCommitted = u.Result.OperationCommitted || old.Result.OperationCommitted
						u.Result.Durable = u.Result.Durable || old.Result.Durable
						u.Changed = u.Changed || old.Changed
						result.Units[n], found = u, true
						break
					}
				}
				if !found {
					result.Units = append(result.Units, u)
				}
				result.ChangedUnits = 0
				for _, unit := range result.Units {
					if unit.Changed {
						result.ChangedUnits++
					}
				}
			}
			return result, true, fmt.Errorf("select %s %s installation surface for recovery: %w", unit.options.Scope, unit.options.Tool, err)
		}
		units = append(units, participant)
		targets = append(targets, participant.Targets()...)
	}
	if selected.terminal == nil && len(unitNamespaces) != 0 {
		return result, true, ErrRecovery
	}
	governanceRegistrations := make([]installregistry.ProjectRegistration, 0, len(governance))
	for n, unit := range governance {
		ref := j.snapshots[len(requests)+n+1]
		if ref.Key != governanceKey(unit) || ref.Kind != "governance-keep" {
			return result, true, ErrRecovery
		}
		raw, selectedInput, err := lease.ControlStore().SelectPublicationInput(ctx, ref.Proof, ref.Path, 16*strictjson.MaxBytes)
		if err != nil {
			return result, true, err
		}
		before, err := governanceengine.DecodeMachineKeepBefore(raw, unit.ProjectPath, unit.Governance.Classification)
		if err := errors.Join(err, selectedInput.Close()); err != nil {
			return result, true, errors.Join(ErrRecovery, err)
		}
		governanceRegistrations = append(governanceRegistrations, governanceRegistration(unit, before.RegistrationClassification()))
		outcome := UnitOutcome{Key: ref.Key, Kind: "governance", Project: unit.ProjectPath, Status: "BLOCKED"}
		for _, observed := range result.Units {
			if observed.Key == ref.Key {
				outcome.Changed = observed.Changed
				break
			}
		}
		target, err := captureGovernanceNamespace(ctx, unit)
		if err != nil {
			return result, true, err
		}
		namespaceOnly = append(namespaceOnly, target)
		targets = append(targets, target)
		if before.NormalizationID != "" {
			privacy := privacyPreparations[ref.Key]
			delete(privacyPreparations, ref.Key)
			canonicalID := governanceNamespaces[ref.Key]
			delete(governanceNamespaces, ref.Key)
			work, err := governanceengine.OpenMachineNormalizationRecovery(ctx, unit.ProjectPath, unit.Governance.Classification, original.Homes.RuntimeHome, lease.ControlStore(), ref.Proof, privacy, canonicalID)
			if err != nil {
				return result, true, err
			}
			normalizations = append(normalizations, work)
		} else {
			normalizations = append(normalizations, nil)
		}
		governanceOutcomes = append(governanceOutcomes, outcome)
	}
	if len(privacyPreparations) != 0 || len(governanceNamespaces) != 0 {
		return result, true, ErrRecovery
	}
	for _, before := range j.snapshots[len(requests)+len(governance)+1 : len(j.snapshots)-1] {
		if before.Kind == codexRepairSnapshot {
			if codexRepair != nil {
				return result, true, ErrRecovery
			}
			selected, err := readCodexRepair(ctx, j, before, original)
			if err != nil {
				return result, true, err
			}
			codexRepair = &selected
			continue
		}
		if before.Kind == upgradeHookKind {
			continue
		}
		if before.Kind == "upgrade-path" {
			if reservation == nil || !reservation.identity.MaintainPATH || pathBefore != nil || before.Key != "upgrade-path" {
				return result, true, ErrRecovery
			}
			raw, input, err := lease.ControlStore().SelectPublicationInput(ctx, before.Proof, before.Path, strictjson.MaxBytes)
			if err != nil {
				return result, true, err
			}
			var path clipath.MachineBefore
			if err := errors.Join(strictjson.Decode(raw, &path), input.Close()); err != nil {
				return result, true, err
			}
			if path.Home != original.Homes.RuntimeHome || path.UserHome != original.Homes.UserHome {
				return result, true, ErrRecovery
			}
			pathBefore = &path
			continue
		}
		if before.Kind != "git-exclude" {
			return result, true, ErrRecovery
		}
		raw, input, err := lease.ControlStore().SelectPublicationInput(ctx, before.Proof, before.Path, 16*strictjson.MaxBytes)
		if err != nil {
			return result, true, err
		}
		exclude, err := recoverGitExclude(ctx, raw, before.Key, requests, selected.events)
		if err = errors.Join(err, input.Close()); err != nil {
			return result, true, err
		}
		excludes = append(excludes, exclude)
		targets = append(targets, exclude.target)
		result.GitExcludes = append(result.GitExcludes, GitExcludeOutcome{Repository: exclude.before.Rules[0].Repository, Status: "BLOCKED"})
	}
	if original.CodexLegacyRepair != (codexRepair != nil) {
		return result, true, ErrRecovery
	}
	registryTarget, err = installcoord.Capture(ctx, original.Homes.RegistryHome)
	if err != nil {
		return result, true, err
	}
	targets = append(targets, registryTarget)
	if err := lease.IncludeRecoveryTargets(ctx, targets); err != nil {
		return result, true, err
	}
	if err := selected.ResumeControls(ctx); err != nil {
		return result, true, err
	}
	if selected.terminal != nil {
		// A proposal becomes a known decision only after exact control
		// publication resumption. Settle controls, then freshly evaluate the
		// current request; never roll back completed business.
		result.Decision, result.Committed = selected.terminal.Decision, true
		if err := lease.ControlStore().ConfirmPublicationDurable(ctx, j.terminal, strictjson.MaxBytes); err != nil {
			return result, true, err
		}
		result.Durable = true
		if selected.terminal.Decision == "applied" {
			if codexRepair != nil {
				summary, err := codexRepair.committedResult(ctx, j, selected.publications[j.recordPath("codex-before.toml")])
				result.CodexRepair = &summary
				if err != nil {
					return result, true, err
				}
			}
			for n, work := range normalizations {
				if work == nil {
					continue
				}
				if err := work.FinalizeNormalization(ctx); err != nil {
					unit := governanceOutcomes[n]
					unit.Status = "PARTIAL"
					unit.RecoveryRequired, unit.ReturnCode, unit.Error = true, 1, inputguard.RedactOutput(err.Error())
					for i := range result.Units {
						if result.Units[i].Key == unit.Key {
							result.Units[i] = unit
							break
						}
					}
					return result, true, err
				}
			}
		}
		for _, exclude := range excludes {
			if err := exclude.cleanup(ctx); err != nil {
				return result, true, err
			}
		}
		if err := j.settle(ctx); err != nil {
			return result, true, err
		}
		result.RecoveryRequired, result.RecoveryPath = false, ""
		if original.CodexLegacyRepair && selected.terminal.Decision == "applied" {
			result.Status, result.ChangedUnits = aggregateStatus(result.Units, false)
		}
		return result, true, nil
	}
	if err := j.check(ctx); err != nil {
		return result, true, err
	}
	var registryRef installregistry.MachineRegistryRecoveryRef
	ready := false
	for _, event := range selected.events {
		if event.Phase == "registry-recovery-ready" {
			if ready || strictjson.Decode(event.Facts, &registryRef) != nil {
				return result, true, ErrRecovery
			}
			ready = true
		}
	}
	projects, globals := registryScopes(requests, governanceRegistrations)
	registrySource := source.Identity.SourceSHA256
	if reservation != nil {
		registrySource = reservation.identity.TargetSourceSHA
	}
	expected := installregistry.MachineRegistryRecoveryOptions{Projects: projects, Globals: globals, Now: original.Now, SourceSHA256: registrySource}
	budget := machineRecoveryBudget
	if request.recoveryTimeout != 0 {
		budget = request.recoveryTimeout
	}
	recoveryCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	result.Compensation.Attempted = true
	registry, err = installregistry.RecoverMachineRegistry(recoveryCtx, installregistry.Options{Homes: original.Homes}, registryTarget, lease, lease.ControlStore(), j.snapshots[len(j.snapshots)-1].Proof, registryRef, expected)
	if registry != nil {
		facts, factErr := registry.Facts()
		result.Registry = &facts
		err = errors.Join(err, factErr)
	}
	if err != nil {
		return result, true, err
	}
	_, registryErr := registry.Compensate(recoveryCtx)
	knownRegistry, factErr := registry.Facts()
	result.Registry = &knownRegistry
	restoreErr := errors.Join(registryErr, factErr)
	allCommitted, allDurable, changed := true, true, knownRegistry.OperationCommitted
	if codexRepair != nil {
		restored, err := codexRepair.restoreCaches(recoveryCtx, j.id)
		changed = changed || restored
		if err != nil {
			allCommitted, allDurable = false, false
			restoreErr = errors.Join(restoreErr, err)
		}
	}
	for n := len(hooks) - 1; n >= 0; n-- {
		if err := hooks[n].compensate(recoveryCtx, original, lease.ControlStore()); err != nil {
			restoreErr = errors.Join(restoreErr, err)
			allCommitted, allDurable = false, false
		}
	}
	if pathBefore != nil {
		path, err := clipath.CompensateMachine(recoveryCtx, *pathBefore)
		if path.OperationID != "" {
			result.PATH = &path
		}
		restoreErr = errors.Join(restoreErr, err)
		changed = changed || path.Changed
		if err != nil {
			allCommitted, allDurable = false, false
		}
	}
	for n := len(excludes) - 1; n >= 0; n-- {
		restored, err := excludes[n].compensate(recoveryCtx, j)
		out := &result.GitExcludes[n]
		out.Changed, out.Compensated, out.RecoveryRequired = restored, restored && err == nil, err != nil
		if out.Compensated {
			out.Status = "COMPENSATED"
		}
		changed = changed || restored
		if err != nil {
			allCommitted, allDurable = false, false
		}
		restoreErr = errors.Join(restoreErr, err)
	}
	for n := len(normalizations) - 1; n >= 0; n-- {
		work := normalizations[n]
		if work == nil {
			continue
		}
		unit := &governanceOutcomes[n]
		restored, err := work.CompensateNormalization(recoveryCtx)
		if err == nil && unit.Changed && !restored {
			err = errors.New("observed governance mutation has no original restoration")
		}
		unit.Changed = unit.Changed || restored
		unit.Compensated = restored && err == nil
		unit.CompensationCommitted, unit.CompensationDurable = unit.Compensated, unit.Compensated
		unit.RecoveryRequired = err != nil
		if unit.Compensated {
			unit.GovernanceStatus = "rolled-back"
		}
		if err != nil {
			unit.ReturnCode, unit.Error = 1, inputguard.RedactOutput(err.Error())
		}
		if unit.Changed {
			changed = true
			allCommitted = allCommitted && unit.CompensationCommitted
			allDurable = allDurable && unit.CompensationDurable
		}
		restoreErr = errors.Join(restoreErr, err)
	}
	result.Units = make([]UnitOutcome, len(requests))
	for n := len(units) - 1; n >= 0; n-- {
		outcome, err := units[n].Restore(recoveryCtx, lease)
		facts := units[n].Facts()
		u := machineRestartUnit(requests[n], outcome)
		if err != nil {
			u.Error, u.ReturnCode = inputguard.RedactOutput(err.Error()), 1
		}
		result.Units[n] = u
		restoreErr = errors.Join(restoreErr, err)
		if !facts.BeforeRestored {
			restoreErr = errors.Join(restoreErr, errors.New("unit original managed Before is not restored"))
		}
		if outcome.Changed {
			changed = true
			allCommitted = allCommitted && outcome.CompensationCommitted
			allDurable = allDurable && outcome.CompensationDurable
		}
	}
	result.Units = append(result.Units, governanceOutcomes...)
	result.ChangedUnits = 0
	for _, unit := range result.Units {
		if unit.Changed {
			result.ChangedUnits++
		}
	}
	result.Compensation.Committed = changed && allCommitted && (!knownRegistry.OperationCommitted || knownRegistry.Restoration.Committed)
	result.Compensation.Durable = changed && allDurable && (!knownRegistry.OperationCommitted || knownRegistry.Restoration.Durable)
	if restoreErr != nil {
		result.Compensation.RecoveryRequired = true
		return result, true, restoreErr
	}
	// Recheck all original captures and the authentic producer Before under
	// their still-retained locks before publishing a machine recovery decision.
	for _, unit := range units {
		if _, err := unit.Restore(recoveryCtx, lease); err != nil {
			return result, true, err
		}
	}
	if err := registry.Check(recoveryCtx); err != nil {
		return result, true, err
	}
	for _, exclude := range excludes {
		if err := exclude.checkBefore(recoveryCtx, false); err != nil {
			return result, true, err
		}
	}
	sourceCheckMu.Lock()
	sourceCheckValid = false
	sourceCheckMu.Unlock()
	if err := checkSharedSource(recoveryCtx); err != nil {
		return result, true, err
	}
	if err := j.append(recoveryCtx, "machine-recovery-verified", result.Units); err != nil {
		return result, true, err
	}
	result.Decision = "compensated"
	result.Committed, result.Durable, err = j.decide(recoveryCtx, "compensated")
	if err != nil {
		return result, true, err
	}
	for _, exclude := range excludes {
		if err := exclude.cleanup(recoveryCtx); err != nil {
			return result, true, err
		}
	}
	if err := j.settle(recoveryCtx); err != nil {
		return result, true, err
	}
	result.RecoveryRequired, result.RecoveryPath = false, ""
	return result, true, nil
}

func machineRestartUnit(request unitRequest, outcome installunit.MachineOutcome) UnitOutcome {
	outcome.Result.Error = inputguard.RedactOutput(outcome.Result.Error)
	return UnitOutcome{Key: request.key, Kind: "surface", Project: request.project, Status: outcome.Result.Status, Result: outcome.Result, Changed: outcome.Changed, Compensated: outcome.Compensated, CompensationCommitted: outcome.CompensationCommitted, CompensationDurable: outcome.CompensationDurable, PriorCommitObserved: outcome.PriorCommitObserved, RecoveryRequired: outcome.Result.RecoveryRequired, FreshDurabilityConfirmed: outcome.FreshDurabilityConfirmed, TargetPreparation: outcome.TargetPreparation, UnitPreparation: outcome.UnitPreparation}
}

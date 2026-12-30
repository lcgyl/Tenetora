package installmachine

import (
	"context"
	"errors"
	"runtime"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type upgradeActivationGrant struct {
	Reservation  string                             `json:"reservation"`
	Manifest     string                             `json:"manifest_sha256"`
	Units        []installunit.UpgradeProjection    `json:"units"`
	Registry     safeio.PublicationProof            `json:"registry"`
	PATH         *clipath.MachineProjection         `json:"path,omitempty"`
	PathResult   *clipath.Result                    `json:"path_result,omitempty"`
	Hooks        *githooks.MachineHookProjection    `json:"hooks,omitempty"`
	ProjectHooks []upgradeHookProjection            `json:"project_hooks,omitempty"`
	Excludes     []upgradeExcludeProjection         `json:"git_excludes,omitempty"`
	Governance   []governance.MachineActivationView `json:"governance,omitempty"`
}

type upgradeCompletion struct {
	Terminal safeio.PublicationProof `json:"terminal"`
	Result   Result                  `json:"result"`
}

func issueUpgradeActivation(ctx context.Context, journal *machineJournal, reservation *upgradeReservation, request Request,
	participants []*installunit.MachineParticipant, projects []*governanceKeep, registry *installregistry.MachineRegistry, path *clipath.MachineBefore, result Result, hooks []upgradeHookProjection, excludes []*gitExclude) (upgradeActivationGrant, error) {
	registryProof, err := registry.UpgradePublication(ctx)
	if err != nil {
		return upgradeActivationGrant{}, err
	}
	grant := upgradeActivationGrant{Reservation: reservation.selected.journal.id, Manifest: reservation.identity.TargetManifest,
		Registry: registryProof, PathResult: result.PATH, ProjectHooks: hooks}
	if request.upgrade.legacyWindowsHooks && len(hooks) != 0 {
		grant.Hooks = &hooks[0].MachineHookProjection
		grant.ProjectHooks = nil
	}
	for _, participant := range participants {
		projection, err := participant.UpgradeProjection(ctx)
		if err != nil {
			return upgradeActivationGrant{}, err
		}
		grant.Units = append(grant.Units, projection)
	}
	for n, exclude := range excludes {
		grant.Excludes = append(grant.Excludes, upgradeExcludeProjection{exclude.before, exclude.publication, result.GitExcludes[n]})
	}
	for n, project := range projects {
		projection, err := project.input.ActivationView(ctx, journal.snapshots[len(participants)+n+1].Proof)
		if err != nil {
			return upgradeActivationGrant{}, err
		}
		grant.Governance = append(grant.Governance, projection)
	}
	if path != nil {
		if result.PATH == nil {
			return upgradeActivationGrant{}, ErrRecovery
		}
		prepared, err := clipath.ProjectMachine(ctx, *path, *result.PATH)
		if err != nil {
			return upgradeActivationGrant{}, err
		}
		grant.PATH = &prepared
	}
	if err := checkUpgradeProjection(ctx, reservation, request, grant); err != nil {
		return upgradeActivationGrant{}, err
	}
	return grant, journal.append(ctx, "upgrade-activation-issued", grant)
}

func activationGrant(events []machineEvent) (*upgradeActivationGrant, error) {
	var result *upgradeActivationGrant
	for _, event := range events {
		if event.Phase != "upgrade-activation-issued" {
			continue
		}
		var grant upgradeActivationGrant
		if result != nil || strictjson.DecodeBounded(event.Facts, &grant, MaxUpgradeResultBytes) != nil {
			return nil, ErrRecovery
		}
		result = &grant
	}
	return result, nil
}

func activateUpgrade(ctx context.Context, journal *machineJournal, reservation *upgradeReservation, request Request, grant upgradeActivationGrant) (result nativeinstall.Result, returned error) {
	var observed nativeinstall.Result
	defer func() {
		if observed.StoreOutcome != nil {
			if result.StoreOutcome == nil {
				snapshot := *observed.StoreOutcome
				result.StoreOutcome = &snapshot
			} else {
				result.StoreOutcome.SourceVerified = result.StoreOutcome.SourceVerified || observed.StoreOutcome.SourceVerified
				result.StoreOutcome.TargetWrites = result.StoreOutcome.TargetWrites || observed.StoreOutcome.TargetWrites
				result.StoreOutcome.ReleasePublished = result.StoreOutcome.ReleasePublished || observed.StoreOutcome.ReleasePublished
				result.StoreOutcome.Published = result.StoreOutcome.Published || observed.StoreOutcome.Published
				result.StoreOutcome.Committed = result.StoreOutcome.Committed || observed.StoreOutcome.Committed
			}
			if result.Version == "" {
				result.Version = observed.Version
			}
			if result.ReleaseID == "" {
				result.ReleaseID = observed.ReleaseID
			}
			if result.StoreStatePath == "" {
				result.StoreStatePath = observed.StoreStatePath
			}
		}
		if returned != nil && result.StoreOutcome != nil {
			result.StoreOutcome.Durable = false
			result.StoreOutcome.RecoveryRequired = true
		}
	}()

	if reservation == nil || request.upgrade == nil || grant.Reservation != reservation.selected.journal.id ||
		grant.Manifest != reservation.identity.TargetManifest || grant.Manifest != request.upgrade.manifest {
		return nativeinstall.Result{}, ErrRecovery
	}
	if reservation.identity.MaintainPATH != (grant.PATH != nil) {
		return nativeinstall.Result{}, ErrRecovery
	}
	ctx, err := withUpgradeHandoffOwner(ctx, journal, reservation, request, grant)
	if err != nil {
		return result, err
	}
	var handled bool
	observed, handled, err = confirmWindowsUpgradeFinal(ctx, journal, reservation, request, grant)
	if handled || err != nil {
		return observed, err
	}
	if err := checkUpgradeProjection(ctx, reservation, request, grant); err != nil {
		return observed, err
	}
	if err := request.upgrade.source.Check(ctx); err != nil {
		return observed, err
	}
	if err := nativeinstall.CheckMachineActivationOrigin(ctx, request.Options.Homes.RuntimeHome, reservation.identity.BeforeManifest, grant.Manifest); err != nil {
		return observed, err
	}
	installed, err := nativeinstall.InstallWithActivationCheck(ctx, request.upgrade.directory, request.Options.Homes.RuntimeHome, grant.Manifest, func() error {
		return errors.Join(checkUpgradeProjection(ctx, reservation, request, grant),
			nativeinstall.CheckMachineActivationOrigin(ctx, request.Options.Homes.RuntimeHome,
				reservation.identity.BeforeManifest, grant.Manifest))
	})
	if err != nil {
		return installed, err
	}
	if err := verifyActivatedUpgrade(ctx, request.Options.Homes.RuntimeHome, reservation.identity); err != nil {
		return installed, err
	}
	return installed, checkUpgradeProjection(ctx, reservation, request, grant)
}

func checkUpgradeProjection(ctx context.Context, reservation *upgradeReservation, request Request, grant upgradeActivationGrant) error {
	if len(grant.Units)+len(grant.Governance) == 0 {
		return ErrRecovery
	}
	for _, unit := range grant.Units {
		if err := unit.Check(ctx); err != nil {
			return err
		}
	}
	for _, project := range grant.Governance {
		if err := project.Check(ctx, request.Options.Homes.RuntimeHome, reservation.selected.journal.store); err != nil {
			return err
		}
	}
	for _, exclude := range grant.Excludes {
		if err := exclude.withSelected(ctx, func(selected *gitExclude) error { return selected.checkAfter(ctx) }); err != nil {
			return err
		}
	}
	if grant.PATH != nil {
		if err := grant.PATH.Check(ctx); err != nil {
			return err
		}
	}
	for _, hook := range grant.hookProjections(request.Options.Root) {
		if err := hook.Check(ctx, upgradeHookOptions(request.Options, hook.Project), reservation.selected.journal.store); err != nil {
			return err
		}
	}
	registry, err := safeio.Open(request.Options.Homes.RegistryHome)
	if err != nil {
		return err
	}
	return errors.Join(registry.CheckPublication(ctx, grant.Registry), registry.Close())
}

func checkUpgradeTerminal(ctx context.Context, reservation *upgradeReservation, request Request, grant upgradeActivationGrant) error {
	return errors.Join(checkUpgradeProjection(ctx, reservation, request, grant),
		verifyActivatedUpgrade(ctx, request.Options.Homes.RuntimeHome, reservation.identity))
}

func verifyActivatedUpgrade(ctx context.Context, home string, want UpgradeIdentity) (returned error) {
	observed, err := installownership.Inspect(ctx, installownership.Options{Home: home})
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, observed.Close()) }()
	if !observed.RuntimeResourcesVerified || observed.Identity == nil ||
		observed.Identity.Version != want.TargetVersion || observed.Identity.ManifestSHA256 != want.TargetManifest ||
		observed.Identity.SourceSHA256 != want.TargetSourceSHA {
		return ErrRecovery
	}
	return nil
}

func observeUpgradeCompletion(ctx context.Context, journal *machineJournal, reservation *upgradeReservation, result Result) error {
	if result.Action != "upgrade" && (result.Action != "install" || !reservation.identity.Fresh) ||
		result.Decision != "applied" || !result.Committed || !result.Durable {
		return ErrRecovery
	}
	return reservation.selected.journal.append(ctx, "upgrade-machine-applied", upgradeCompletion{journal.terminal, result})
}

func settleUpgradeReservation(ctx context.Context, reservation *upgradeReservation) error {
	j := reservation.selected.journal
	if reservation.selected.terminal == nil {
		if _, _, err := j.decide(ctx, "applied"); err != nil {
			return err
		}
	}
	return j.settle(ctx)
}

func completedUpgrade(ctx context.Context, lease *installcoord.Lease, reservation *upgradeReservation, request Request) (Result, bool, error) {
	for i := len(reservation.selected.events) - 1; i >= 0; i-- {
		event := reservation.selected.events[i]
		if event.Phase != "upgrade-machine-applied" {
			continue
		}
		var completion upgradeCompletion
		if strictjson.DecodeBounded(event.Facts, &completion, MaxUpgradeResultBytes) != nil || completion.Result.Decision != "applied" ||
			!completion.Result.Committed || !completion.Result.Durable || completion.Result.Activation == nil {
			return Result{}, true, ErrRecovery
		}
		if err := lease.ControlStore().ConfirmPublicationDurable(ctx, completion.Terminal, strictjson.MaxBytes); err != nil {
			return completion.Result, true, err
		}
		if err := verifyActivatedUpgrade(ctx, request.Options.Homes.RuntimeHome, reservation.identity); err != nil {
			return completion.Result, true, err
		}
		completion.Result.RecoveryPath, completion.Result.RecoveryRequired = "", false
		return completion.Result, true, settleUpgradeReservation(ctx, reservation)
	}
	return Result{}, false, nil
}

func resumeUpgradeActivation(ctx context.Context, selected *restartJournal, reservation *upgradeReservation, request Request, result Result, grant upgradeActivationGrant) (Result, error) {
	if reservation == nil || request.upgrade == nil || selected.intent.Plan.SurfaceCount != len(grant.Units) {
		return result, ErrRecovery
	}
	if err := grant.checkHookSnapshots(request.Options, selected); err != nil {
		return result, err
	}
	j := selected.journal
	if err := selected.ResumeControls(ctx); err != nil {
		return result, err
	}
	result.Action = "upgrade"
	if reservation.identity.Fresh {
		result.Action = "install"
	}
	result.Units = []UnitOutcome{}
	for _, event := range selected.events {
		if event.Phase == "unit-observed" {
			var unit UnitOutcome
			if strictjson.Decode(event.Facts, &unit) != nil {
				return result, ErrRecovery
			}
			result.Units = append(result.Units, unit)
		}
	}
	result.Status, result.ChangedUnits = aggregateStatus(result.Units, false)
	if result.Status != "FULL" && result.Status != "PENDING_TRUST" || len(result.Units) != len(grant.Units)+len(grant.Governance) {
		return result, ErrRecovery
	}
	result.PATH = grant.PathResult
	for _, hook := range grant.hookProjections(request.Options.Root) {
		result.recordUpgradeHook(request.Options.Root, hook.Project, hook.Result)
	}
	result.Decision = "applied"
	if selected.terminal == nil {
		if runtime.GOOS == "windows" && !request.upgrade.nativeCaller && !reservation.identity.Fresh {
			result.Decision, result.Status, result.ActivationDeferred = "", "PARTIAL", true
			return result, nil
		}
		var native nativeinstall.Result
		var err error
		switch {
		case request.upgrade.nativeCompletion != nil:
			native = *request.upgrade.nativeCompletion
			if runtime.GOOS == "windows" && !reservation.identity.Fresh {
				var handled bool
				var confirmed nativeinstall.Result
				confirmed, handled, err = confirmWindowsUpgradeFinal(ctx, j, reservation, request, grant)
				if handled {
					native = confirmed
				}
			}

			if err == nil {
				err = checkUpgradeTerminal(ctx, reservation, request, grant)
			}
		default:
			if runtime.GOOS == "windows" {
				if err := reservation.selected.journal.append(ctx, "upgrade-windows-native-issued", grant.Manifest); err != nil {
					return result, err
				}
			}
			native, err = activateUpgrade(ctx, selected.journal, reservation, request, grant)
		}
		result.Activation = &native
		if err != nil {
			result.Decision = ""
			return result, err
		}
		if err := j.append(ctx, "upgrade-native-observed", native); err != nil {
			return result, err
		}
		result.Committed, result.Durable, err = j.decide(ctx, "applied", func() error {
			return checkUpgradeTerminal(ctx, reservation, request, grant)
		})
		if err != nil {
			return result, err
		}
	} else if selected.terminal.Decision != "applied" {
		return result, ErrRecovery
	} else {
		if err := j.store.ConfirmPublicationDurable(ctx, j.terminal, strictjson.MaxBytes); err != nil {
			return result, err
		}
		result.Committed, result.Durable = true, true
		for _, event := range selected.events {
			if event.Phase == "upgrade-native-observed" {
				var native nativeinstall.Result
				if strictjson.Decode(event.Facts, &native) != nil || native.Version != reservation.identity.TargetVersion {
					return result, ErrRecovery
				}
				result.Activation = &native
			}
		}
		if result.Activation == nil {
			return result, ErrRecovery
		}
		if err := verifyActivatedUpgrade(ctx, request.Options.Homes.RuntimeHome, reservation.identity); err != nil {
			return result, err
		}
	}
	for _, hook := range grant.hookProjections(request.Options.Root) {
		if err := hook.finalize(ctx, request.Options, j.store); err != nil {
			return result, err
		}
	}
	for n, project := range grant.Governance {
		if err := project.Finalize(ctx, request.Options.Homes.RuntimeHome, j.store); err != nil {
			return result, err
		}
		if project.Prepared {
			out := &result.Units[len(grant.Units)+n]
			out.GovernanceStatus = "repaired"
			if project.Status == "legacy-owned" {
				out.GovernanceStatus = "migrated"
			}
		}
	}
	for _, exclude := range grant.Excludes {
		if err := exclude.withSelected(ctx, func(selected *gitExclude) error { return selected.cleanup(ctx) }); err != nil {
			return result, err
		}
		result.GitExcludes = append(result.GitExcludes, exclude.Outcome)
	}
	if err := observeUpgradeCompletion(ctx, j, reservation, result); err != nil {
		return result, err
	}
	if err := j.settle(ctx); err != nil {
		return result, err
	}
	if err := settleUpgradeReservation(ctx, reservation); err != nil {
		return result, err
	}
	result.RecoveryPath, result.RecoveryRequired = "", false
	return result, nil
}

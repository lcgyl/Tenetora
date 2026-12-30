package installmachine

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"runtime"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// UpgradeIdentity joins the active release selected by the old CLI and the
// independently verified archive selected for the worker.
type UpgradeIdentity struct {
	BeforeSourceSHA string `json:"before_source_sha256"`
	BeforeManifest  string `json:"before_manifest_sha256"`
	BeforeSnapshot  string `json:"before_snapshot_sha256"`
	BeforeVersion   string `json:"before_version"`
	BeforeBinary    string `json:"before_binary_sha256"`
	TargetVersion   string `json:"target_version"`
	TargetManifest  string `json:"target_manifest_sha256"`
	TargetSourceSHA string `json:"target_source_sha256"`
	TargetBinary    string `json:"target_binary_sha256"`
	MaintainPATH    bool   `json:"maintain_path"`
	Shell           string `json:"shell,omitempty"`
	Fresh           bool   `json:"fresh,omitempty"`
}

type upgradeIssue struct {
	Generation string `json:"generation"`
	TokenSHA   string `json:"token_sha256"`
}

type UpgradeAuthorization struct {
	OperationID string `json:"operation_id"`
	Generation  string `json:"generation"`
	Token       string `json:"token"`
}

type upgradeReservation struct {
	identity UpgradeIdentity
	selected *restartJournal
}

func reservationPrefix(lease *installcoord.Lease) string { return "upgrade-" + lease.ControlPrefix() }

func readUpgradeReservation(ctx context.Context, lease *installcoord.Lease) (*upgradeReservation, error) {
	selected, err := selectRestartJournal(ctx, lease.ControlStore(), reservationPrefix(lease), lease.CheckControlPath)
	if err != nil || selected == nil {
		return nil, err
	}
	j := selected.journal
	if len(j.snapshots) == 0 || j.snapshots[0].Key != "upgrade-source" || j.snapshots[0].Kind != "upgrade" {
		return nil, errors.Join(ErrRecovery, selected.close())
	}
	ref := j.snapshots[0]
	raw, input, err := lease.ControlStore().SelectPublicationInput(ctx, ref.Proof, ref.Path, strictjson.MaxBytes)
	if err != nil {
		return nil, errors.Join(err, selected.close())
	}
	var identity UpgradeIdentity
	if err := errors.Join(strictjson.Decode(raw, &identity), input.Close()); err != nil {
		return nil, errors.Join(err, selected.close())
	}
	if identity.Fresh != (len(j.snapshots) == 2) || !identity.Fresh && len(j.snapshots) != 1 {
		return nil, errors.Join(ErrRecovery, selected.close())
	}
	return &upgradeReservation{identity, selected}, nil
}

func (r *upgradeReservation) close() error {
	if r == nil {
		return nil
	}
	return r.selected.close()
}

func (r *upgradeReservation) checkOriginalRuntime(active installownership.Report) error {
	if r.identity.Fresh {
		if !active.RuntimeResourcesVerified || active.Identity == nil ||
			active.Identity.ManifestSHA256 != r.identity.TargetManifest ||
			active.Identity.SourceSHA256 != r.identity.TargetSourceSHA {
			return ErrRecovery
		}
		return nil
	}
	if !active.RuntimeResourcesVerified || active.Identity == nil ||
		active.Identity.ManifestSHA256 != r.identity.BeforeManifest ||
		active.Identity.SourceSHA256 != r.identity.BeforeSourceSHA ||
		active.SnapshotSHA256 != r.identity.BeforeSnapshot {
		return ErrRecovery
	}
	return nil
}

func verifyInstallationExecutor(ctx context.Context, active installownership.Report, request Request) error {
	if request.ExpectedRuntimeManifest != "" && (active.Identity == nil || active.Identity.ManifestSHA256 != request.ExpectedRuntimeManifest) {
		return errors.New("bootstrap source differs from the active runtime; use tenetora upgrade to change releases")
	}
	if request.upgrade == nil {
		return installunit.VerifyMachineExecutingSource(ctx, active)
	}
	return request.upgrade.source.Check(ctx)
}

func checkUpgradeScope(requests []unitRequest, governance []installplan.Unit) error {
	if len(governance)+len(requests) == 0 {
		return errors.New("the Go upgrade requires existing installed surfaces or project governance")
	}
	return nil
}

// CheckUpgradePlanCoverage checks whether the selected participants can
// replace the shared runtime. It is advisory until checked under the lease.
func CheckUpgradePlanCoverage(ctx context.Context, o installplan.Options, plan installplan.Plan) error {
	requests, governance, err := selectUnitRequests(o, plan)
	if err != nil {
		return err
	}
	if err := checkUpgradeScope(requests, governance); err != nil {
		return err
	}
	return checkSharedRuntimeScope(ctx, o, requests)
}

func checkSharedRuntimeScope(ctx context.Context, o installplan.Options, requests []unitRequest) error {
	inventory, err := installregistry.Read(ctx, installregistry.Options{Homes: o.Homes})
	if err != nil {
		return err
	}
	covered := func(tool, scope, root string) bool {
		for _, selected := range requests {
			if selected.options.Tool == tool && selected.options.Scope == scope &&
				(scope == "global" || selected.project == root) {
				return true
			}
		}
		return false
	}
	for tool, scopes := range inventory.Document.Global.Surfaces {
		if len(scopes) != 0 && !covered(tool, "global", "") {
			return errors.New("other registered installation surfaces share this runtime and require coordinated upgrade")
		}
	}
	var dshRoots []string
	for _, request := range requests {
		if request.options.Tool == "dsh" && request.options.Scope == "global" {
			dshRoots = append(dshRoots, request.options.TargetRoot)
		}
	}
	if err := installunit.CheckDSHMachineUpgradeTargets(ctx, o.Homes.RuntimeHome, dshRoots); err != nil {
		return err
	}
	for _, project := range inventory.Document.Projects {
		if len(project.Surfaces) == 0 {
			continue
		}
		if _, err := os.Stat(project.Path); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		for tool, scopes := range project.Surfaces {
			if len(scopes) != 0 && !covered(tool, "project", project.Path) {
				return errors.New("registered project installation surfaces require coordinated upgrade with the shared runtime")
			}
		}
	}
	return nil
}

// ObserveReservedUpgrade keeps current release detection separate from
// recovery of a native activation already qualified by the machine journal.
// The result permits only the exact original candidate to be acquired again.
type UpgradeResume struct {
	Identity UpgradeIdentity
	Plan     installplan.Plan
	intent   machineIntent
}

// UpgradeRequestObservation contains only authenticated request facts. It is
// deliberately separate from UpgradeResume: it cannot supply a plan to source
// acquisition or authorize runtime recovery, publication or removal.
type UpgradeRequestObservation struct {
	identity UpgradeIdentity
	intent   machineIntent
}

func (r *UpgradeRequestObservation) Fresh() bool { return r != nil && r.identity.Fresh }

func (r *UpgradeRequestObservation) CheckRequest(options installplan.Options, maintainPATH bool, shell string) error {
	if r == nil {
		return ErrRecovery
	}
	return checkReservedUpgradeRequest(r.identity, r.intent, options, maintainPATH, shell)
}

// CheckRequest compares the current CLI request before source acquisition.
// The machine coordinator repeats the check against the live reservation.
func (r *UpgradeResume) CheckRequest(options installplan.Options, maintainPATH bool, shell string) error {
	return checkReservedUpgradeRequest(r.Identity, r.intent, options, maintainPATH, shell)
}

func checkReservedUpgradeRequest(identity UpgradeIdentity, intent machineIntent, options installplan.Options, maintainPATH bool, shell string) error {
	if identity.MaintainPATH != maintainPATH || maintainPATH && identity.Shell != shell {
		return errors.New("machine recovery request differs from the original PATH selection")
	}
	options.Version, options.DryRun = identity.TargetVersion, false
	return intent.matchRequest(options)
}

// ObserveReservedUpgradeRequest authenticates the original control journal,
// snapshots and upgrade-source publication only. Request mismatches can then
// be rejected before any hint repair, source acquisition or native inventory
// recovery. A matching caller must still use ObserveReservedUpgrade and all
// of its executing-image and current/source checks before proceeding.
func ObserveReservedUpgradeRequest(ctx context.Context, home string) (_ *UpgradeRequestObservation, returned error) {
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrNativeLockLineage) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	reservation, err := readUpgradeReservation(ctx, lease)
	if err != nil || reservation == nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, reservation.close()) }()
	return &UpgradeRequestObservation{identity: reservation.identity, intent: reservation.selected.intent}, nil
}

func ObserveReservedUpgrade(ctx context.Context, home string) (_ *UpgradeResume, returned error) {
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrNativeLockLineage) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	reservation, err := readUpgradeReservation(ctx, lease)
	if err != nil || reservation == nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, reservation.close()) }()
	active := reservation.identity
	resume := &UpgradeResume{Identity: active, Plan: reservation.selected.intent.Plan, intent: reservation.selected.intent}
	if active.Fresh {
		return resume, nil
	}
	if err := installunit.VerifyReservedUpgradeExecutable(ctx, active.BeforeBinary, active.TargetBinary); err != nil {
		return nil, err
	}
	if err := nativeinstall.CheckMachineActivationOrigin(ctx, home, active.BeforeManifest, active.TargetManifest); err != nil {
		return nil, err
	}
	return resume, nil
}

// ReserveUpgrade uses the same native lease as every project or global
// installation writer. The worker receives the secret through a private pipe.
// The private journal retains only its digest and binds it to one generation.
func ReserveUpgrade(ctx context.Context, o installplan.Options, plan installplan.Plan, active installownership.Report, target UpgradeIdentity) (_ UpgradeAuthorization, returned error) {
	if !plan.Ready || plan.ProjectPath != o.Root || plan.PackageVersion != o.Version || target.TargetVersion != o.Version ||
		target.TargetManifest == "" || target.TargetSourceSHA == "" || target.TargetBinary == "" || o.DryRun || o.Now.IsZero() {
		return UpgradeAuthorization{}, ErrUnsupported
	}
	runtime, err := installcoord.Capture(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return UpgradeAuthorization{}, err
	}
	defer func() { returned = errors.Join(returned, runtime.Close()) }()
	lease, err := installcoord.Open(ctx, runtime, nil)
	if err != nil {
		return UpgradeAuthorization{}, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	if err := lease.CheckMaintenance(ctx); err != nil {
		return UpgradeAuthorization{}, err
	}
	if err := requireNoRuntimePending(ctx, lease); err != nil {
		return UpgradeAuthorization{}, err
	}
	reserved, err := readUpgradeReservation(ctx, lease)
	if err != nil {
		return UpgradeAuthorization{}, err
	}
	defer func() { returned = errors.Join(returned, reserved.close()) }()
	if reserved != nil {
		sameTarget := reserved.identity.TargetVersion == target.TargetVersion &&
			reserved.identity.TargetManifest == target.TargetManifest && reserved.identity.TargetSourceSHA == target.TargetSourceSHA &&
			reserved.identity.TargetBinary == target.TargetBinary && reserved.identity.MaintainPATH == target.MaintainPATH &&
			reserved.identity.Shell == target.Shell
		if !sameTarget || reserved.selected.intent.matchRequest(o) != nil {
			return UpgradeAuthorization{}, errors.New("another upgrade source is reserved by the original machine request")
		}
	}
	settled, err := resumeCompensatedReservation(ctx, o.Homes.RuntimeHome, lease, reserved)
	if err != nil {
		return UpgradeAuthorization{}, err
	}
	if settled {
		if err := reserved.close(); err != nil {
			return UpgradeAuthorization{}, err
		}
		reserved = nil
	}
	var j *machineJournal
	if reserved == nil {
		if err := CheckUpgradePlanCoverage(ctx, o, plan); err != nil {
			return UpgradeAuthorization{}, err
		}
		if err := installunit.VerifyMachineExecutingSource(ctx, active); err != nil {
			return UpgradeAuthorization{}, err
		}
		fresh, err := installownership.Revalidate(ctx, installownership.Options{Home: o.Homes.RuntimeHome}, active.Snapshot)
		if err != nil {
			return UpgradeAuthorization{}, err
		}
		if err := fresh.Close(); err != nil {
			return UpgradeAuthorization{}, err
		}
		target.BeforeSourceSHA, target.BeforeManifest, target.BeforeSnapshot, target.BeforeVersion =
			active.Identity.SourceSHA256, active.Identity.ManifestSHA256, active.SnapshotSHA256, active.Identity.Version
		for _, file := range active.Resources {
			if file.Role == "native-executable" {
				target.BeforeBinary = file.SHA256
			}
		}
		pending, err := selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
		if err != nil || pending != nil {
			return UpgradeAuthorization{}, errors.Join(ErrRecovery, err, pending.close())
		}
		raw, err := json.Marshal(target)
		if err != nil {
			return UpgradeAuthorization{}, err
		}
		intent := machineIntent{Format: machineIntentFormat, Request: recoveryRequest(o), Plan: plan}
		j, err = createJournal(ctx, lease.ControlStore(), reservationPrefix(lease), intent,
			[]privateSnapshot{{Key: "upgrade-source", Kind: "upgrade", Payload: raw}}, lease.CheckControlPath)
		if err != nil {
			return UpgradeAuthorization{}, err
		}
		defer func() { returned = errors.Join(returned, j.close()) }()
		if err := j.activate(ctx); err != nil {
			return UpgradeAuthorization{}, err
		}
	} else {
		if err := installunit.VerifyReservedUpgradeExecutable(ctx, reserved.identity.BeforeBinary, reserved.identity.TargetBinary); err != nil {
			return UpgradeAuthorization{}, err
		}
		if err := nativeinstall.CheckMachineActivationOrigin(ctx, o.Homes.RuntimeHome, reserved.identity.BeforeManifest, reserved.identity.TargetManifest); err != nil {
			return UpgradeAuthorization{}, err
		}
		if err := reserved.selected.ResumeControls(ctx); err != nil {
			return UpgradeAuthorization{}, err
		}
		j = reserved.selected.journal
	}
	var entropy [48]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return UpgradeAuthorization{}, err
	}
	grantID := hex.EncodeToString(entropy[16:])
	auth := UpgradeAuthorization{OperationID: j.id, Generation: hex.EncodeToString(entropy[:16]), Token: grantID}
	if err := j.append(ctx, "upgrade-worker-issued", upgradeIssue{auth.Generation, digest([]byte(auth.Token))}); err != nil {
		return UpgradeAuthorization{}, err
	}
	return auth, nil
}

func authorizeUpgrade(ctx context.Context, lease *installcoord.Lease, request Request) (*upgradeReservation, error) {
	if err := requireNoRuntimePending(ctx, lease); err != nil {
		return nil, err
	}
	r, err := readUpgradeReservation(ctx, lease)
	if err != nil {
		return nil, err
	}
	if r == nil && request.upgrade == nil {
		return nil, nil
	}
	fail := func(err error) (*upgradeReservation, error) {
		return nil, errors.Join(err, r.close())
	}
	if r == nil || request.upgrade == nil || request.upgrade.source == nil {
		return fail(errors.Join(ErrRecovery, errors.New("upgrade worker has no matching reservation")))
	}
	auth := request.upgrade.authorization
	if request.upgrade.nativeCompletion != nil {
		auth.OperationID = r.selected.journal.id
	}
	if r.selected.journal.id != auth.OperationID || r.identity.Fresh != request.upgrade.fresh || r.identity.TargetManifest != request.upgrade.manifest ||
		r.identity.TargetVersion != request.Options.Version {
		return fail(errors.Join(ErrRecovery, errors.New("upgrade worker selected a different source or operation")))
	}
	if err := r.selected.intent.matchRequest(request.Options); err != nil {
		return fail(err)
	}
	if err := request.upgrade.source.Check(ctx); err != nil {
		return fail(err)
	}
	if request.upgrade.nativeCaller {
		if err := installunit.VerifyReservedUpgradeExecutable(ctx, r.identity.BeforeBinary, r.identity.TargetBinary); err != nil {
			return fail(err)
		}
	}
	if request.upgrade.nativeCompletion != nil {
		native := request.upgrade.nativeCompletion
		if native.Version != r.identity.TargetVersion || native.StoreOutcome == nil ||
			!native.StoreOutcome.Committed || !native.StoreOutcome.Durable || native.StoreOutcome.RecoveryRequired {
			return fail(ErrRecovery)
		}
		published := false
		for _, event := range r.selected.events {
			var manifest string
			if event.Phase == "upgrade-windows-native-issued" && strictjson.Decode(event.Facts, &manifest) == nil &&
				manifest == r.identity.TargetManifest {
				published = true
			}
		}
		if !published {
			return fail(ErrRecovery)
		}
		if err := verifyActivatedUpgrade(ctx, request.Options.Homes.RuntimeHome, r.identity); err != nil {
			return fail(err)
		}
		if err := r.selected.ResumeControls(ctx); err != nil {
			return fail(err)
		}
		return r, nil
	}
	var issue upgradeIssue
	for _, event := range r.selected.events {
		if event.Phase == "upgrade-worker-issued" {
			if strictjson.Decode(event.Facts, &issue) != nil {
				return fail(ErrRecovery)
			}
		}
	}
	if issue.Generation != auth.Generation || issue.Generation == "" || auth.Token == "" ||
		subtle.ConstantTimeCompare([]byte(issue.TokenSHA), []byte(digest([]byte(auth.Token)))) != 1 {
		return fail(errors.Join(ErrRecovery, errors.New("upgrade worker generation or proof does not match the issued handoff")))
	}
	if err := r.selected.ResumeControls(ctx); err != nil {
		return fail(err)
	}
	return r, nil
}

type upgradeOperation struct {
	authorization      UpgradeAuthorization
	source             *installunit.MachineUpgradeSource
	manifest           string
	directory          string
	nativeCaller       bool
	nativeCompletion   *nativeinstall.Result
	fresh              bool
	legacyWindowsHooks bool
	expandedDSH        bool
	reservedPlan       *installplan.Plan
}

func ExecuteUpgrade(ctx context.Context, o installplan.Options, auth UpgradeAuthorization, directory, manifest string, extendedHooks, expandedDSH bool) (Result, error) {
	selected, err := installunit.SelectMachineUpgradeSource(ctx, directory, manifest)
	if err != nil {
		return Result{Format: Format, Action: "upgrade", Status: "BLOCKED"}, err
	}
	defer selected.Close()
	upgrade := &upgradeOperation{authorization: auth, source: selected, manifest: manifest, directory: directory,
		legacyWindowsHooks: runtime.GOOS == "windows" && !extendedHooks, expandedDSH: expandedDSH}
	return Execute(ctx, Request{Options: o, Now: o.Now, upgrade: upgrade})
}

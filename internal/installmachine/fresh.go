package installmachine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type freshRuntime struct {
	Before installcoord.TargetFacts `json:"before"`
	Result nativeinstall.Result     `json:"result"`
	After  installcoord.TargetFacts `json:"after"`
}

// ProbeFresh is the bootstrap's read-only dispatch check. A pending fresh
// transaction takes precedence over the now-visible prepared runtime.
func ProbeFresh(ctx context.Context, o installplan.Options) (_ bool, pending bool, returned error) {
	if err := installcoord.CheckMaintenance(ctx, o.Homes.RuntimeHome); err != nil {
		return false, false, err
	}
	if err := recoverLegacyTakeover(ctx, o.Homes.RuntimeHome); err != nil {
		return false, false, err
	}
	target, err := installcoord.Capture(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return false, false, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	facts, err := target.Facts()
	if err != nil {
		return false, false, err
	}
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err == nil {
		defer func() { returned = errors.Join(returned, lease.Close()) }()
		if err := requireNoRuntimePending(ctx, lease); err != nil {
			return false, false, err
		}
		reserved, err := readUpgradeReservation(ctx, lease)
		if err != nil {
			return false, false, err
		}
		if reserved != nil {
			defer func() { returned = errors.Join(returned, reserved.close()) }()
			if !reserved.identity.Fresh {
				return false, false, ErrRecovery
			}
			return true, true, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, false, err
	}
	if facts.Present {
		if o.TakeoverLegacy {
			eligible, err := legacyTakeoverEligible(ctx, o.Homes.RuntimeHome)
			if err != nil {
				return false, false, err
			}
			if eligible {
				return true, false, nil
			}
		}
		return false, false, nil
	}
	plan, err := installplan.Build(ctx, o)
	if err != nil {
		return false, false, err
	}
	if plan.SurfaceCount == 1 && plan.GovernanceCount == 0 {
		needed, err := RequiresProjectMachine(ctx, o, plan)
		if err != nil || !needed {
			return false, false, err
		}
	}
	if _, _, err := selectUnitRequests(o, plan); err != nil {
		return false, false, nil
	}
	parent, err := safeio.OpenInput(filepath.Dir(facts.Path))
	if err != nil {
		return false, false, err
	}
	err = errors.Join(checkMachineControlParent(ctx, parent), parent.Close())
	return err == nil, false, err
}

// ExecuteFresh seals the originally absent shared home before native
// publication. The exact verified runtime is a prepared machine participant
// until the original surface, registry and PATH request has a terminal.
func ExecuteFresh(ctx context.Context, o installplan.Options, directory, manifest string, maintainPATH bool, shell string) (result Result, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	result = Result{Format: Format, Action: "install", Status: "BLOCKED", Units: []UnitOutcome{}}
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			result.RecoveryRequired = true
			if result.Committed || result.Activation != nil {
				result.Status = "PARTIAL"
			} else {
				result.Status = "BLOCKED"
			}
			returned = errors.Join(returned, err)
			result.Error = FailureDiagnostic(returned)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return result, err
	}
	candidate, err := installunit.SelectMachineUpgradeSource(ctx, directory, manifest)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, candidate.Close()) }()
	bundle, err := nativeinstall.Verify(directory, manifest)
	if err != nil {
		return result, err
	}
	o.Version, o.Existing, o.Action = bundle.Manifest.Version, false, "install"
	o.Root, err = installregistry.NormalizePath(o.Root, o.Homes.UserHome)
	if err != nil {
		return result, err
	}
	if o.TakeoverLegacy {
		activation, backup, err := takeoverLegacyRuntime(ctx, directory, o.Homes.RuntimeHome, manifest)
		result.Activation, result.LegacyBackup = &activation, backup
		if err != nil {
			return result, err
		}
		outcome, err := Execute(ctx, Request{Options: o, Now: o.Now})
		if outcome.Activation == nil {
			outcome.Activation = &activation
		}
		outcome.LegacyBackup = backup
		return outcome, err
	}
	var plan installplan.Plan
	resume, err := ObserveReservedUpgrade(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return result, err
	}
	if resume != nil {
		if !resume.Identity.Fresh {
			return result, ErrRecovery
		}
		plan = resume.Plan
	} else {
		plan, err = installplan.Build(ctx, o)
		if err != nil {
			return result, err
		}
	}
	if _, _, err := selectUnitRequests(o, plan); err != nil {
		return result, err
	}
	identity := UpgradeIdentity{Fresh: true, BeforeManifest: manifest, BeforeVersion: bundle.Manifest.Version,
		BeforeBinary: bundle.BinaryFile.SHA256, BeforeSourceSHA: bundle.Manifest.SourceSHA256,
		TargetManifest: manifest, TargetVersion: bundle.Manifest.Version, TargetSourceSHA: bundle.Manifest.SourceSHA256,
		TargetBinary: bundle.BinaryFile.SHA256, MaintainPATH: maintainPATH, Shell: shell}
	auth, native, pending, err := reserveFreshRuntime(ctx, o, plan, identity, directory)
	result.Activation = native
	result.RecoveryRequired = pending
	if err != nil {
		return result, err
	}
	request := &upgradeOperation{authorization: auth, source: candidate, manifest: manifest, directory: directory, fresh: true}
	result, err = Execute(ctx, Request{Options: o, Now: o.Now, upgrade: request})
	if result.Activation == nil {
		result.Activation = native
	}
	if err != nil {
		result.RecoveryRequired = true
	}
	return result, err
}

func reserveFreshRuntime(ctx context.Context, o installplan.Options, plan installplan.Plan, identity UpgradeIdentity, directory string) (_ UpgradeAuthorization, _ *nativeinstall.Result, pending bool, returned error) {
	target, err := installcoord.Capture(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return UpgradeAuthorization{}, nil, false, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	before, err := target.Facts()
	if err != nil {
		return UpgradeAuthorization{}, nil, false, err
	}
	lease, err := installcoord.Open(ctx, target, nil)
	if err != nil {
		return UpgradeAuthorization{}, nil, false, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	if err := lease.CheckMaintenance(ctx); err != nil {
		return UpgradeAuthorization{}, nil, false, err
	}
	if err := requireNoRuntimePending(ctx, lease); err != nil {
		return UpgradeAuthorization{}, nil, true, err
	}
	reserved, err := readUpgradeReservation(ctx, lease)
	if err != nil {
		return UpgradeAuthorization{}, nil, true, err
	}
	defer func() { returned = errors.Join(returned, reserved.close()) }()
	var journal *machineJournal
	var recorded *freshRuntime
	var proposed *nativeinstall.FreshPublication
	if reserved == nil {
		if before.Present || o.DryRun {
			return UpgradeAuthorization{}, nil, false, errors.New("fresh machine installation requires a missing native runtime")
		}
		raw, err := json.Marshal(identity)
		if err != nil {
			return UpgradeAuthorization{}, nil, false, err
		}
		origin, err := json.Marshal(before)
		if err != nil {
			return UpgradeAuthorization{}, nil, false, err
		}
		intent := machineIntent{Format: machineIntentFormat, Request: recoveryRequest(o), Plan: plan}
		journal, err = createJournal(ctx, lease.ControlStore(), reservationPrefix(lease), intent,
			[]privateSnapshot{{Key: "upgrade-source", Kind: "upgrade", Payload: raw}, {Key: "fresh-runtime", Kind: "fresh", Payload: origin}}, lease.CheckControlPath)
		if err != nil {
			return UpgradeAuthorization{}, nil, true, err
		}
		defer func() { returned = errors.Join(returned, journal.close()) }()
		if err := journal.activate(ctx); err != nil {
			return UpgradeAuthorization{}, nil, true, err
		}
	} else {
		if reserved.identity != identity || reserved.selected.intent.matchRequest(o) != nil {
			return UpgradeAuthorization{}, nil, true, ErrRecovery
		}
		if err := reserved.selected.ResumeControls(ctx); err != nil {
			return UpgradeAuthorization{}, nil, true, err
		}
		journal = reserved.selected.journal
		for _, event := range reserved.selected.events {
			if event.Phase == "fresh-runtime-issued" {
				var fact nativeinstall.FreshPublication
				if strictjson.Decode(event.Facts, &fact) != nil || fact.ManifestSHA256 != identity.TargetManifest || fact.RootID == "" {
					return UpgradeAuthorization{}, nil, true, ErrRecovery
				}
				proposed = &fact
				continue
			}
			if event.Phase != "fresh-runtime-prepared" {
				continue
			}
			var fact freshRuntime
			if recorded != nil || strictjson.Decode(event.Facts, &fact) != nil {
				return UpgradeAuthorization{}, nil, true, ErrRecovery
			}
			recorded = &fact
		}
	}
	original, err := readFreshBefore(ctx, journal)
	if err != nil {
		return UpgradeAuthorization{}, nil, true, err
	}
	if recorded == nil {
		if !reflect.DeepEqual(original, before) &&
			(proposed == nil || !before.Present || before.Path != original.Path || before.TargetID != proposed.RootID) {
			return UpgradeAuthorization{}, nil, true, ErrRecovery
		}
		native, err := nativeinstall.InstallFreshWithPublication(ctx, directory, o.Homes.RuntimeHome, identity.TargetManifest, proposed,
			func() error { return errors.Join(journal.check(ctx), target.Check(ctx)) }, func(publication nativeinstall.FreshPublication) error {
				if err := journal.append(ctx, "fresh-runtime-issued", publication); err != nil {
					return err
				}
				proposed = &publication
				return nil
			})
		if err != nil {
			return UpgradeAuthorization{}, &native, true, err
		}
		if err := verifyActivatedUpgrade(ctx, o.Homes.RuntimeHome, identity); err != nil {
			return UpgradeAuthorization{}, &native, true, err
		}
		current, err := installcoord.Capture(ctx, o.Homes.RuntimeHome)
		if err != nil {
			return UpgradeAuthorization{}, &native, true, err
		}
		after, err := current.Facts()
		if err := errors.Join(err, current.Close()); err != nil || !after.Present || after.Path != original.Path {
			return UpgradeAuthorization{}, &native, true, errors.Join(ErrRecovery, err)
		}
		if proposed != nil && proposed.RootID != after.TargetID {
			return UpgradeAuthorization{}, &native, true, ErrRecovery
		}
		recorded = &freshRuntime{Before: original, Result: native, After: after}
		if err := journal.append(ctx, "fresh-runtime-prepared", recorded); err != nil {
			return UpgradeAuthorization{}, &native, true, err
		}
	} else if !reflect.DeepEqual(original, recorded.Before) || !reflect.DeepEqual(before, recorded.After) {
		return UpgradeAuthorization{}, nil, true, ErrRecovery
	}
	var entropy [48]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return UpgradeAuthorization{}, &recorded.Result, true, err
	}
	grantID := hex.EncodeToString(entropy[16:])
	auth := UpgradeAuthorization{OperationID: journal.id, Generation: hex.EncodeToString(entropy[:16]), Token: grantID}
	if err := journal.append(ctx, "upgrade-worker-issued", upgradeIssue{auth.Generation, digest([]byte(auth.Token))}); err != nil {
		return UpgradeAuthorization{}, &recorded.Result, true, err
	}
	return auth, &recorded.Result, true, nil
}

func readFreshBefore(ctx context.Context, j *machineJournal) (installcoord.TargetFacts, error) {
	var before installcoord.TargetFacts
	if len(j.snapshots) != 2 || j.snapshots[1].Key != "fresh-runtime" || j.snapshots[1].Kind != "fresh" {
		return before, ErrRecovery
	}
	ref := j.snapshots[1]
	raw, selected, err := j.store.SelectPublicationInput(ctx, ref.Proof, ref.Path, strictjson.MaxBytes)
	if err != nil {
		return before, err
	}
	err = errors.Join(strictjson.Decode(raw, &before), selected.Close())
	if err != nil || before.Present || len(before.Missing) == 0 {
		return before, errors.Join(ErrRecovery, err)
	}
	return before, nil
}

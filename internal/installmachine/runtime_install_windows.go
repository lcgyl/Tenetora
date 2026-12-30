package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type runtimeImmutableIssued struct {
	Format      string                              `json:"format"`
	Operation   string                              `json:"operation"`
	Publication safeio.WindowsImmutableReleaseProof `json:"publication"`
}

type runtimeInstallPhaseKey struct{}

func runtimeInstallPhase(ctx context.Context, phase string) error {
	if hook, _ := ctx.Value(runtimeInstallPhaseKey{}).(func(string) error); hook != nil {
		return hook(phase)
	}
	return ctx.Err()
}

func checkRuntimeApplied(ctx context.Context, home string, wanted runtimeBundleIdentity) error {
	b, _, err := nativeinstall.InspectContext(ctx, home)
	if err != nil {
		return err
	}
	if runtimeBundle(b) != wanted {
		return ErrRecovery
	}
	return nil
}

// Read only original public events. A matching native file is not an issuer.
func runtimeIssuedState(ctx context.Context, selected *restartJournal) (native *runtimeNativeIssued, final *runtimeFinalIssued, release *safeio.WindowsImmutableReleaseProof, returned error) {
	for _, p := range selected.publications {
		if err := selected.journal.store.CheckPublication(ctx, p); err != nil {
			return nil, nil, nil, err
		}
	}
	for _, event := range selected.events {
		switch event.Phase {
		case "runtime-native-issued":
			if native != nil {
				return nil, nil, nil, ErrRecovery
			}
			var value runtimeNativeIssued
			if err := strictjson.DecodeBounded(event.Facts, &value, MaxUpgradeResultBytes); err != nil {
				return nil, nil, nil, err
			}
			if value.Format != windowsRuntimeOwnerFormat || value.Operation != selected.journal.id {
				return nil, nil, nil, ErrRecovery
			}
			if err := safeio.ValidateWindowsStoreTransactionPublication(value.Publication, value.Record); err != nil {
				return nil, nil, nil, err
			}
			native = &value
		case "runtime-final-issued":
			if final != nil {
				return nil, nil, nil, ErrRecovery
			}
			var value runtimeFinalIssued
			if err := strictjson.DecodeBounded(event.Facts, &value, MaxUpgradeResultBytes); err != nil {
				return nil, nil, nil, err
			}
			if value.Format != windowsRuntimeOwnerFormat || value.Operation != selected.journal.id {
				return nil, nil, nil, ErrRecovery
			}
			final = &value
		case "runtime-immutable-issued":
			var value runtimeImmutableIssued
			if err := strictjson.DecodeBounded(event.Facts, &value, MaxUpgradeResultBytes); err != nil {
				return nil, nil, nil, err
			}
			p := value.Publication
			if value.Format != windowsRuntimeOwnerFormat || value.Operation != selected.journal.id || len(p.Nodes) < 1 || len(p.Nodes) > 4 || len(p.Security) != len(p.Nodes) {
				return nil, nil, nil, ErrRecovery
			}
			if release != nil {
				prior := *release
				if len(p.Nodes) != len(prior.Nodes)+1 {
					return nil, nil, nil, ErrRecovery
				}
				prefix := p
				prefix.Nodes = prefix.Nodes[:len(prior.Nodes)]
				prefix.Security = prefix.Security[:len(prior.Security)]
				if !reflect.DeepEqual(prefix, prior) {
					return nil, nil, nil, ErrRecovery
				}
			} else if len(p.Nodes) != 1 {
				return nil, nil, nil, ErrRecovery
			}
			release = &p
		case "runtime-handoff-child-granted", "runtime-handoff-wait-settled":
			return nil, nil, nil, ErrRecovery
		}
	}
	if final != nil {
		if native == nil || final.Publication.Transaction != native.Publication {
			return nil, nil, nil, ErrRecovery
		}
		if err := safeio.ValidateWindowsStoreFinalPublication(final.Publication, native.Record); err != nil {
			return nil, nil, nil, err
		}
	}
	return native, final, release, selected.journal.check(ctx)
}

func retainRuntimeOutcome(result *nativeinstall.Result, known nativeinstall.Result, err error) {
	if result.Status == "" {
		result.Status = known.Status
		result.Version = known.Version
		result.ReleaseID = known.ReleaseID
		result.StoreStatePath = known.StoreStatePath
	}
	if known.StoreOutcome != nil {
		if result.StoreOutcome == nil {
			value := *known.StoreOutcome
			result.StoreOutcome = &value
		} else {
			o, k := result.StoreOutcome, known.StoreOutcome
			o.SourceVerified = o.SourceVerified || k.SourceVerified
			o.TargetWrites = o.TargetWrites || k.TargetWrites
			o.ReleasePublished = o.ReleasePublished || k.ReleasePublished
			o.Published = o.Published || k.Published
			o.Committed = o.Committed || k.Committed
		}
	}
	if err != nil && result.StoreOutcome != nil {
		result.StoreOutcome.Durable = false
		result.StoreOutcome.RecoveryRequired = true
	}
}

type runtimeKnownFailure struct {
	known nativeinstall.Result
	cause error
}

func (e *runtimeKnownFailure) Error() string { return e.cause.Error() }
func (e *runtimeKnownFailure) Unwrap() error { return e.cause }

// Authenticate recorded facts without treating current filesystem checks as
// proof that historical publication/commit never happened. Old Before v1 can
// supply these facts; its missing inventory cannot authorize further writes.
func runtimeRecordedResult(intent runtimeCopyIntent, before runtimeCopyBefore, j *machineJournal, native *runtimeNativeIssued, final *runtimeFinalIssued) (nativeinstall.Result, error) {
	result := nativeinstall.Result{Status: "runtime-owner-pending", Version: intent.Desired.Version, StoreStatePath: nativeinstall.StoreStatePath, StoreOutcome: &nativeinstall.StoreOutcome{RecoveryRequired: true, Phase: "owner-control-pending", RecoveryPath: j.slotName}}
	if native == nil {
		return result, nil
	}
	p := native.Publication
	if before.Format != runtimeCopyIntentFormat || (before.Native.Format != "tenetora-windows-copy-before-v1" && before.Native.Format != "tenetora-windows-copy-before-v2" && before.Native.Format != "tenetora-windows-copy-before-v3") || before.Native.Home != intent.Fingerprint || before.Native.Directories[0].ID != intent.Target.TargetID || p.Home != intent.Fingerprint || p.RootID != intent.Target.TargetID || p.StateID != before.Native.Directories[3].ID || p.ReleaseID != intent.Desired.Version+"-"+intent.Desired.Manifest || p.ManifestSHA256 != intent.Desired.Manifest || p.WorkerSHA256 != intent.Desired.Binary {
		return nativeinstall.Result{}, ErrRecovery
	}
	result.ReleaseID = p.ReleaseID
	result.Status = "original-native-pending"
	result.StoreOutcome.SourceVerified = true
	result.StoreOutcome.TargetWrites = true
	result.StoreOutcome.ReleasePublished = true
	result.StoreOutcome.Phase = "original-native-recorded"
	if final != nil {
		if final.Publication.Transaction != p {
			return nativeinstall.Result{}, ErrRecovery
		}
		result.Status = "completion-unconfirmed"
		result.StoreOutcome.Published = true
		result.StoreOutcome.Committed = true
		result.StoreOutcome.Phase = "original-final-recorded"
	}
	return result, nil
}

// Completion may inspect an already applied terminal under its original lease.
// Native execution and handoff entry continue to require the active protocol.
func checkRuntimeCompletion(ctx context.Context, home string, raw json.RawMessage, selected *restartJournal, native runtimeNativeIssued, final runtimeFinalIssued) (returned error) {
	active := selected.terminalProposal == nil
	if !active && selected.terminalProposal.Decision != "applied" {
		return ErrRecovery
	}
	p := native.Publication
	s, err := selectRuntimeOwner(ctx, home, raw, p.Home, p.RootID, p.StateID, p.WorkerSHA256, active)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	ref, err := windowsOriginalJournalRef(selected.journal)
	if err != nil || !reflect.DeepEqual(ref, s.reference.Journal) {
		return errors.Join(ErrRecovery, err)
	}
	if _, err := runtimeNativeRecord(ctx, s, p); err != nil {
		return err
	}
	found, err := runtimeFinalRecord(ctx, s, final.Publication)
	if err != nil || !found {
		return errors.Join(ErrRecovery, err)
	}
	return s.check(ctx)
}

func confirmRuntimeFinal(ctx context.Context, home string, raw json.RawMessage, selected *restartJournal, known nativeinstall.Result) (result nativeinstall.Result, returned error) {
	result = known
	if known.StoreOutcome != nil {
		value := *known.StoreOutcome
		result.StoreOutcome = &value
	}
	defer func() { retainRuntimeOutcome(&result, known, returned) }()
	native, final, _, err := runtimeIssuedState(ctx, selected)
	if err != nil || native == nil || final == nil {
		return result, errors.Join(ErrRecovery, err)
	}
	intent, ok := selected.domainIntent.(runtimeCopyIntent)
	if !ok || home != intent.Home || native.Publication.ManifestSHA256 != intent.Desired.Manifest || native.Publication.ReleaseID != intent.Desired.Version+"-"+intent.Desired.Manifest {
		return result, ErrRecovery
	}
	if known.StoreOutcome != nil && (!known.StoreOutcome.Committed || !known.StoreOutcome.Durable || known.StoreOutcome.RecoveryRequired || known.ReleaseID != native.Publication.ReleaseID) {
		return result, ErrRecovery
	}
	if err := checkRuntimeCompletion(ctx, home, raw, selected, *native, *final); err != nil {
		return result, err
	}
	if known.StoreOutcome == nil {
		known = nativeinstall.Result{Status: "completion-unconfirmed", Version: intent.Desired.Version, ReleaseID: native.Publication.ReleaseID, StoreStatePath: nativeinstall.StoreStatePath, StoreOutcome: &nativeinstall.StoreOutcome{SourceVerified: true, TargetWrites: true, ReleasePublished: true, Published: true, Committed: true, RecoveryRequired: true}}
		result = known
	}
	result, err = nativeinstall.ConfirmWindowsStoreFinal(ctx, home, final.Publication, native.Record)
	return result, err
}

// The runtime-only copy path owns one source keeper, coordinator lease and
// typed journal. Current/fresh installations retain their existing protocols.
func InstallWindowsRuntimeOnly(ctx context.Context, homes installregistry.Homes, sourceDir, manifest string, keepCurrent bool, before func(context.Context, *installcoord.Lease) error) (result nativeinstall.Result, returned error) {
	home, err := installregistry.NormalizePath(homes.RuntimeHome, homes.UserHome)
	if err != nil {
		return result, err
	}
	homes.RuntimeHome = home
	sourceDir, err = filepath.Abs(sourceDir)
	if err != nil {
		return result, err
	}
	var source *installunit.MachineUpgradeSource
	var known nativeinstall.Result
	owned := false
	defer func() {
		if source != nil {
			returned = errors.Join(returned, source.Close())
		}
		var recorded *runtimeKnownFailure
		if errors.As(returned, &recorded) {
			retainRuntimeOutcome(&result, recorded.known, returned)
		}
		retainRuntimeOutcome(&result, known, returned)
		if returned != nil && result.StoreOutcome != nil {
			result.StoreOutcome.Durable = false
			result.StoreOutcome.RecoveryRequired = result.StoreOutcome.RecoveryRequired || result.StoreOutcome.TargetWrites || owned
		}
	}()
	returned = withRuntimeOwnerTargetLease(ctx, homes, func(lease *installcoord.Lease, target *installcoord.Target) (operationErr error) {
		if err := lease.Covers(ctx, target); err != nil {
			return err
		}
		facts, err := target.Facts()
		if err != nil {
			return err
		}
		wanted := runtimeCopyIntent{runtimeCopyIntentFormat, home, digest([]byte(home)), facts, runtimeBundleIdentity{}, keepCurrent}
		op := &runtimeCopyOperation{home: home, intent: wanted, lease: lease, source: source}
		selected, err := selectJournalForDomain(ctx, lease.ControlStore(), runtimePrefix(lease), lease.CheckControlPath, runtimeCopyDomain())
		if err != nil {
			return err
		}
		if selected == nil {
			selected, err = completedRuntimeForRequest(ctx, lease, wanted, manifest)
			if err != nil {
				return err
			}
		}
		alreadySettled := selected != nil && len(selected.journal.transitions) == 2 && selected.slotObserved[selected.journal.transitions[1].After]
		defer func() {
			if selected != nil {
				operationErr = errors.Join(operationErr, selected.close())
			} else if op.journal != nil {
				operationErr = errors.Join(operationErr, op.journal.close())
			}
		}()
		var native *runtimeNativeIssued
		var final *runtimeFinalIssued
		if selected != nil {
			owned = true
			intent, ok := selected.domainIntent.(runtimeCopyIntent)
			if !ok || intent.Home != home || !reflect.DeepEqual(intent.Target, facts) || intent.Desired.Manifest != manifest || intent.KeepCurrent != keepCurrent {
				return ErrRecovery
			}
			wanted.Desired = intent.Desired
			j := selected.journal
			if len(j.snapshots) != 1 || j.snapshots[0].Key != "runtime-before" || j.snapshots[0].Kind != "runtime-copy" {
				return ErrRecovery
			}
			op.journal, op.selected, op.intent = j, selected, intent
			if err := readHandoffOwnerSnapshot(ctx, selected, 0, &op.before); err != nil {
				return err
			}
			pending, err := lease.ControlStore().PendingFixedPublication(ctx, j.slotName)
			if err != nil {
				return errors.Join(ErrRecovery, err)
			}
			native, final, op.release, err = runtimeIssuedState(ctx, selected)
			if err != nil {
				return err
			}
			op.prepared, err = runtimePreparedEvent(ctx, selected, op.before)
			if err != nil {
				return err
			}
			if pending && (selected.terminal == nil || selected.terminal.Decision != "applied") {
				if selected.terminalProposal != nil || len(j.transitions) != 1 || j.transitions[0].Before == nil || native != nil || final != nil || op.release != nil || !runtimeOnlyPreparedEvents(selected.events) {
					return ErrRecovery
				}
				if err := nativeinstall.CheckWindowsCopyBefore(ctx, home, op.before.nativeOriginal(op.prepared)); err != nil {
					return err
				}
			}
			if op.release != nil && (op.release.Home != wanted.Fingerprint || op.release.HomeID != facts.TargetID || op.release.ReleaseID != intent.Desired.Version+"-"+manifest || op.release.ManifestSHA256 != manifest) {
				return ErrRecovery
			}
			if err := op.reference(ctx); err != nil {
				return err
			}
			known, err = runtimeRecordedResult(intent, op.before, j, native, final)
			if err != nil {
				return err
			}
			if op.prepared != nil && native == nil {
				known.Status = "original-prepared-pending"
				known.StoreOutcome.SourceVerified = true
				known.StoreOutcome.TargetWrites = true
				known.StoreOutcome.Phase = "original-prepared-recorded"
				known.StoreOutcome.RecoveryPath = safeio.PrivateRuntimePreparedPath
			}
			result = known
			if op.release != nil && native == nil {
				known = nativeinstall.Result{Status: "original-release-pending", Version: intent.Desired.Version, ReleaseID: op.release.ReleaseID, StoreStatePath: nativeinstall.StoreStatePath, StoreOutcome: &nativeinstall.StoreOutcome{TargetWrites: true, ReleasePublished: len(op.release.Nodes) == 4, RecoveryRequired: true, RecoveryPath: "releases/" + op.release.ReleaseID}}
				result = known
			}
			if native != nil && final != nil {
				if err := checkRuntimeCompletion(ctx, home, op.raw, selected, *native, *final); err != nil {
					return err
				}
				known = nativeinstall.Result{Status: "completion-unconfirmed", Version: intent.Desired.Version, ReleaseID: native.Publication.ReleaseID, StoreStatePath: nativeinstall.StoreStatePath, StoreOutcome: &nativeinstall.StoreOutcome{SourceVerified: true, TargetWrites: true, ReleasePublished: true, Published: true, Committed: true, RecoveryRequired: true}}
				result = known
			}
		}
		source, err = installunit.SelectMachineUpgradeBundle(ctx, sourceDir, manifest)
		if err != nil {
			return err
		}
		op.source = source
		bundle, err := nativeinstall.Verify(sourceDir, manifest)
		if err != nil {
			return err
		}
		wanted.Desired = runtimeBundle(bundle)
		if selected != nil && !reflect.DeepEqual(op.intent, wanted) {
			return ErrRecovery
		}
		if selected == nil {
			op.intent = wanted
		}
		if err := source.Check(ctx); err != nil {
			return err
		}
		if selected != nil && selected.terminalProposal != nil {
			if native == nil || final == nil || selected.terminalProposal.Decision != "applied" {
				return ErrRecovery
			}
			check := func(checkCtx context.Context) error {
				return errors.Join(op.check(checkCtx), checkRuntimeCompletion(checkCtx, home, op.raw, selected, *native, *final))
			}
			consumer, err := safeio.WithWindowsStoreTransactionAuthority(ctx, safeio.WindowsStoreTransactionAuthority{
				Verify: func(checkCtx context.Context, p safeio.WindowsStoreTransactionPublication) error {
					if p != native.Publication {
						return ErrRecovery
					}
					return check(checkCtx)
				},
				VerifyFinal: func(checkCtx context.Context, p safeio.WindowsStoreFinalPublication) error {
					if p != final.Publication {
						return ErrRecovery
					}
					return check(checkCtx)
				},
			})
			if err != nil {
				return err
			}
			result, err = confirmRuntimeFinal(consumer, home, op.raw, selected, nativeinstall.Result{})
			if err != nil {
				return err
			}
			if err := check(ctx); err != nil {
				return err
			}
			if err := selected.ResumeControls(ctx); err != nil {
				return err
			}
			if err := selected.journal.settle(ctx); err != nil {
				return err
			}
			if alreadySettled {
				result.Status = "already-installed"
				result.StoreOutcome.TargetWrites = false
				result.StoreOutcome.Phase = "already-installed"
				result.StoreOutcome.RecoveryPath = ""
				known.StoreOutcome.TargetWrites = false
			}
			return nil
		}
		// Auxiliary recovery shares this exclusion, after every foreign domain
		// and our own pending owner have been selected without mutations.
		if before != nil {
			if selected != nil {
				if err := op.check(ctx); err != nil {
					return err
				}
			}
			if err := before(ctx, lease); err != nil {
				return err
			}
		}
		hooks := nativeinstall.WindowsStoreOwnerHooks{}
		hooks.Observe = func(callCtx context.Context, store *safeio.Store, actual nativeinstall.Bundle) (context.Context, nativeinstall.Result, bool, error) {
			empty := nativeinstall.Result{}
			if runtimeBundle(actual) != wanted.Desired {
				return callCtx, empty, true, ErrRecovery
			}
			_, _, pending, err := store.WindowsStorePendingIdentity(callCtx)
			if err != nil {
				return callCtx, empty, true, err
			}
			if native == nil {
				if pending || final != nil {
					return callCtx, empty, true, ErrRecovery
				}
				return callCtx, empty, false, source.Check(callCtx)
			}
			next, err := op.authority(callCtx, false)
			if err != nil {
				return callCtx, empty, true, err
			}
			if pending {
				return next, empty, false, op.check(callCtx)
			}
			confirmed, err := confirmRuntimeFinal(next, home, op.raw, selected, empty)
			return next, confirmed, true, err
		}
		hooks.Bind = func(callCtx context.Context, original nativeinstall.WindowsStoreOriginal) (context.Context, error) {
			if native != nil || runtimeBundle(original.Desired) != wanted.Desired {
				return callCtx, ErrRecovery
			}
			if err := original.CheckBefore(callCtx); err != nil {
				return callCtx, err
			}
			if op.journal == nil {
				owned = true
				op.before = runtimeCopyBefore{runtimeCopyIntentFormat, runtimeBundle(original.Installed), runtimeCopyReceipt(original.Receipt), original.Before}
				raw, err := json.Marshal(op.before)
				if err != nil {
					return callCtx, err
				}
				op.journal, err = createJournalForDomain(callCtx, lease.ControlStore(), runtimePrefix(lease), wanted, []privateSnapshot{{"runtime-before", "runtime-copy", raw}}, runtimeCopyDomain(), lease.CheckControlPath)
				if err != nil {
					return callCtx, err
				}
				op.journal.checkpoint = func(checkCtx context.Context, phase string) error { return runtimeInstallPhase(checkCtx, phase) }
				if err := op.journal.activate(callCtx); err != nil {
					return callCtx, err
				}
			} else if runtimeBundle(original.Installed) != op.before.Installed || original.Receipt != nativeinstall.Receipt(op.before.Receipt) {
				return callCtx, ErrRecovery
			}
			if err := original.Controller.CheckBeforeWithPrepared(callCtx, op.before.Native, op.prepared); err != nil {
				return callCtx, err
			}
			op.controller, op.checkBefore = original.Controller, original.CheckBefore
			original.Before = op.before.Native
			original.Prepared = op.prepared
			op.original = &original
			if err := errors.Join(op.reference(callCtx), op.check(callCtx)); err != nil {
				return callCtx, err
			}
			if err := nativeinstall.CheckWindowsCopyOriginalInventory(callCtx, original, op.release); err != nil {
				return callCtx, err
			}
			if selected != nil {
				if err := selected.ResumeControls(callCtx); err != nil {
					return callCtx, err
				}
				if err := errors.Join(op.check(callCtx), nativeinstall.CheckWindowsCopyOriginalInventory(callCtx, original, op.release)); err != nil {
					return callCtx, err
				}
			}
			return op.authority(callCtx, true)
		}
		hooks.Publish = func(callCtx context.Context, controller *safeio.WindowsReleaseStoreController, image safeio.WindowsReleaseStoreImage) (safeio.WindowsReleaseStoreOutcome, error) {
			if op.journal == nil {
				return safeio.WindowsReleaseStoreOutcome{}, ErrRecovery
			}
			if op.release == nil {
				proof, found, err := controller.RecordedReleaseProof(callCtx, image)
				if err != nil || found {
					return safeio.WindowsReleaseStoreOutcome{ReleasePublished: found, ReleaseProof: proof}, err
				}
			}
			_, out, err := controller.PublishImmutableRelease(callCtx, image, op.release, func(p safeio.WindowsImmutableReleaseProof) error {
				if err := op.check(callCtx); err != nil {
					return err
				}
				if err := op.journal.append(callCtx, "runtime-immutable-issued", runtimeImmutableIssued{windowsRuntimeOwnerFormat, op.journal.id, p}); err != nil {
					return err
				}
				op.release = &p
				if err := op.check(callCtx); err != nil {
					return err
				}
				return runtimeInstallPhase(callCtx, "immutable-checkpoint")
			})
			return out, err
		}
		nativeCtx, err := nativeinstall.WithWindowsStoreOwner(ctx, hooks)
		if err != nil {
			return err
		}
		switch {
		case selected != nil && native == nil && op.release != nil:
			result, err = nativeinstall.ResumeWindowsCopyBefore(nativeCtx, sourceDir, home, manifest, keepCurrent, nativeinstall.WindowsCopyBeforeResume{Prepared: op.prepared, Before: op.before.Native, Receipt: nativeinstall.Receipt(op.before.Receipt), Installed: nativeinstall.WindowsCopyInstalled{Version: op.before.Installed.Version, ManifestSHA256: op.before.Installed.Manifest, SourceSHA256: op.before.Installed.Source, BinarySHA256: op.before.Installed.Binary}, Release: *op.release})
		case selected != nil:
			result, err = nativeinstall.InstallWindowsCopyOwned(nativeCtx, sourceDir, home, manifest, keepCurrent)
		case keepCurrent:
			result, err = nativeinstall.InstallInitialOrCurrent(nativeCtx, sourceDir, home, manifest)
		default:
			result, err = nativeinstall.Install(nativeCtx, sourceDir, home, manifest)
		}
		if err != nil {
			return err
		}
		if op.journal == nil {
			return source.Check(ctx)
		}
		if err := runtimeInstallPhase(ctx, "native-complete"); err != nil {
			return err
		}
		out := result.StoreOutcome
		if out == nil || !out.Committed || !out.Durable || out.RecoveryRequired {
			return ErrRecovery
		}
		if err := op.check(ctx); err != nil {
			return err
		}
		if err := op.journal.append(ctx, "runtime-native-observed", result); err != nil {
			return err
		}
		committed, durable, err := op.journal.decide(ctx, "applied", func() error { return errors.Join(op.check(ctx), checkRuntimeApplied(ctx, home, wanted.Desired)) })
		if err != nil || !committed || !durable {
			return errors.Join(ErrRecovery, err)
		}
		if err := runtimeInstallPhase(ctx, "outer-decided"); err != nil {
			return err
		}
		return op.journal.settle(ctx)
	})
	return result, returned
}

// Repeating the exact completed request consumes its original native/final
// proof. A replaced settled slot with a missing final observation also reaches
// this branch, so it cannot manufacture a second native operation.
func completedRuntimeForRequest(ctx context.Context, lease *installcoord.Lease, wanted runtimeCopyIntent, manifest string) (selected *restartJournal, returned error) {
	store, prefix := lease.ControlStore(), runtimePrefix(lease)
	history, err := readJournalHistory(ctx, store, prefix, lease.CheckControlPath, runtimeCopyDomain())
	if err != nil || len(history) == 0 {
		return nil, err
	}
	ordered, err := orderMachineHistory(history)
	if err != nil {
		return nil, err
	}
	head := ordered[len(ordered)-1]
	if !head.complete {
		return nil, ErrRecovery
	}
	if err := store.CheckPublication(ctx, head.settled); err != nil {
		return nil, err
	}
	current, err := loadJournalDescriptor(ctx, store, prefix, head.descriptor.Path, lease.CheckControlPath, runtimeCopyDomain())
	if err != nil {
		return nil, err
	}
	defer func() {
		if selected == nil {
			returned = errors.Join(returned, current.close())
		}
	}()
	if *current.historyRecord(ctx) != *head {
		return nil, ErrRecovery
	}
	intent, ok := current.domainIntent.(runtimeCopyIntent)
	if !ok {
		return nil, ErrRecovery
	}
	if intent.Home != wanted.Home || intent.Desired.Manifest != manifest || intent.KeepCurrent != wanted.KeepCurrent || !reflect.DeepEqual(intent.Target, wanted.Target) {
		return nil, nil
	}
	if current.terminal == nil || current.terminal.Decision != "applied" {
		return nil, ErrRecovery
	}
	return current, nil
}

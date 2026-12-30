package installmachine

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// A partially replaced runtime settlement slot fences ordinary root listings.
// Authenticate that one original applied operation before observing competing
// domains around its exact marker. This authorizes no publication or repair.
func runtimeOwnerForeignCheck(ctx context.Context, lease *installcoord.Lease) (returned error) {
	pending, err := lease.ControlStore().PendingFixedPublication(ctx, runtimePrefix(lease)+"active.json")
	if err != nil {
		return err
	}
	if !pending {
		return runtimeForeignCheck(ctx, lease)
	}
	selected, err := selectJournalForDomain(ctx, lease.ControlStore(), runtimePrefix(lease), lease.CheckControlPath, runtimeCopyDomain())
	if err != nil || selected == nil {
		return errors.Join(ErrRecovery, err, selected.close())
	}
	defer func() { returned = errors.Join(returned, selected.close()) }()
	intent, ok := selected.domainIntent.(runtimeCopyIntent)
	if !ok {
		return ErrRecovery
	}
	native, final, release, err := runtimeIssuedState(ctx, selected)
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	var known runtimeCopyBefore
	j := selected.journal
	if len(j.snapshots) != 1 || j.snapshots[0].Key != "runtime-before" || j.snapshots[0].Kind != "runtime-copy" {
		return ErrRecovery
	}
	if err := readHandoffOwnerSnapshot(ctx, selected, 0, &known); err != nil {
		return err
	}
	recorded, err := runtimeRecordedResult(intent, known, j, native, final)
	if err != nil {
		return err
	}
	extension, err := runtimePreparedEvent(ctx, selected, known)
	if err != nil {
		return err
	}
	if extension != nil && native == nil {
		recorded.Status = "original-prepared-pending"
		recorded.StoreOutcome.SourceVerified = true
		recorded.StoreOutcome.TargetWrites = true
		recorded.StoreOutcome.Phase = "original-prepared-recorded"
		recorded.StoreOutcome.RecoveryPath = safeio.PrivateRuntimePreparedPath
	}
	defer func() {
		if returned != nil && recorded.StoreOutcome != nil {
			returned = &runtimeKnownFailure{recorded, returned}
		}
	}()
	op := runtimeCopyOperation{home: intent.Home, intent: intent, lease: lease, journal: selected.journal}
	if err := op.reference(ctx); err != nil {
		return err
	}
	var check func() error
	var last machineSlotTransition
	if selected.terminal != nil {
		if selected.terminal.Decision != "applied" || len(selected.journal.transitions) != 2 || native == nil || final == nil {
			return ErrRecovery
		}
		last = selected.journal.transitions[1]
		check = func() error {
			return errors.Join(lease.Check(ctx), checkRuntimeCompletion(ctx, intent.Home, op.raw, selected, *native, *final))
		}
	} else {
		if selected.terminalProposal != nil || len(selected.journal.transitions) != 1 || native != nil || final != nil || release != nil || !runtimeOnlyPreparedEvents(selected.events) {
			return ErrRecovery
		}
		j := selected.journal
		if len(j.snapshots) != 1 || j.snapshots[0].Key != "runtime-before" || j.snapshots[0].Kind != "runtime-copy" {
			return ErrRecovery
		}
		var before runtimeCopyBefore
		if err := readHandoffOwnerSnapshot(ctx, selected, 0, &before); err != nil {
			return err
		}
		if before.Format != runtimeCopyIntentFormat || before.Native.Home != intent.Fingerprint || before.Native.Directories[0].ID != intent.Target.TargetID {
			return ErrRecovery
		}
		extension, err := runtimePreparedEvent(ctx, selected, before)
		if err != nil {
			return err
		}
		last = j.transitions[0]
		check = func() error {
			return errors.Join(lease.Check(ctx), j.check(ctx), nativeinstall.CheckWindowsCopyBefore(ctx, intent.Home, before.nativeOriginal(extension)))
		}
	}
	if err := check(); err != nil {
		return err
	}
	if last.Before == nil {
		return ErrRecovery
	}
	if err := lease.ControlStore().WithFixedPublicationObservation(ctx, *last.Before, last.After, func(readCtx context.Context) error { return runtimeForeignCheck(readCtx, lease) }); err != nil {
		return err
	}
	return check()
}

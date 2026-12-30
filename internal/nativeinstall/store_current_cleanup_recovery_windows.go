//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"io/fs"
	"reflect"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// This entry accepts only the original SOURCE-phase record transition. The
// ordinary reader and complete-live opener continue to refuse active cleanup.
func openWindowsCurrentCleanupRecordRecoveryOwner(ctx context.Context, home string) (owner *windowsCurrentCleanupOwner, returned error) {
	owner, err := openWindowsCurrentCleanupControls(ctx, home)
	if err != nil {
		return nil, err
	}
	selectedOwner := owner
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, selectedOwner.Close())
		}
	}()
	state := owner.state.Cleanup
	if state == nil || state.Complete || state.Proposal == nil || state.Garbage != nil || owner.state.Pending != nil {
		return nil, safeio.ErrChanged
	}
	if state.Record != nil && state.Record.FileID == state.Proposal.FileID {
		return nil, safeio.ErrChanged
	}
	known := false
	for _, version := range owner.state.Releases {
		if reflect.DeepEqual(version, state.Version) {
			known = true
		}
	}
	if !known || owner.state.Current == nil || owner.state.Current.TargetRoot == "releases/"+state.Version.ReleaseID {
		return nil, safeio.ErrChanged
	}
	if err := owner.checkCleanupImage(ctx); err != nil {
		return nil, err
	}
	for _, p := range []*safeio.PublicationProof{state.Proposal, state.Record} {
		if p == nil {
			continue
		}
		if err := owner.recordProofShape(*p); err != nil {
			return nil, err
		}
		raw, input, err := owner.store.SelectPublicationAnchorInput(ctx, *p, strictjson.MaxBytes)
		if err != nil {
			return nil, err
		}
		if p == state.Proposal {
			err = owner.validateProposedRecord(ctx, raw)
		}
		err = errors.Join(err, input.Close())
		if err != nil {
			return nil, err
		}
	}
	pending, err := owner.store.PendingFixedPublication(ctx, state.Proposal.Path)
	if err != nil {
		return nil, err
	}
	if pending {
		// Only the independently authenticated original pair may settle its
		// own fixed record before ordinary directory discovery is possible.
		if state.Record == nil {
			return nil, safeio.ErrChanged
		}
	} else if err := owner.checkRecordRecoveryInventory(ctx); err != nil {
		return nil, err
	}
	if err := owner.journal.ConfirmDurable(ctx); err != nil {
		return nil, err
	}
	if err := owner.Check(ctx); err != nil {
		return nil, err
	}
	keep = true
	return owner, nil
}

func (o *windowsCurrentCleanupOwner) checkRecordRecoveryInventory(ctx context.Context) error {
	return o.checkCleanupSnapshotInventory(ctx, o.state)
}

func (o *windowsCurrentCleanupOwner) checkCleanupSnapshotInventory(ctx context.Context, state windowsCurrentStoreState) error {
	publication := FreshPublication{RootID: state.RootID, Skeleton: &o.descriptor.Skeleton, Journal: &o.descriptor.Journal, Descriptor: state.Descriptor, Receipt: state.Receipt}
	return checkWindowsCurrentControlInventory(ctx, o.store, publication, state, func(safeio.WindowsImmutableReleaseProof) error { return safeio.ErrChanged }, false)
}

type windowsCurrentCleanupRecoveryEffects struct {
	TargetWrites            bool
	JournalAppended         bool
	JournalRecoveryRequired bool
}

func (o *windowsCurrentCleanupOwner) recoverRecordProposal(ctx context.Context) (effects windowsCurrentCleanupRecoveryEffects, returned error) {
	beforeAppends, beforeUncertain := o.journalAppends, o.journalUncertain
	defer func() {
		effects.JournalAppended = o.journalAppends != beforeAppends
		effects.JournalRecoveryRequired = o.journalUncertain != beforeUncertain
		effects.TargetWrites = effects.TargetWrites || effects.JournalAppended || effects.JournalRecoveryRequired
	}()
	if err := o.Check(ctx); err != nil {
		return effects, err
	}
	state := o.state.Cleanup
	if state == nil || state.Proposal == nil || state.Garbage != nil || state.Complete {
		return effects, safeio.ErrChanged
	}
	proposal := *state.Proposal
	raw, anchor, err := o.store.SelectPublicationAnchorInput(ctx, proposal, strictjson.MaxBytes)
	if err != nil {
		return effects, err
	}
	if err := errors.Join(o.validateProposedRecord(ctx, raw), anchor.Close()); err != nil {
		return effects, err
	}
	if state.Record != nil {
		out, err := o.store.RecoverFixedPublication(ctx, *state.Record, proposal)
		var applied interface{ NamespaceApplied() bool }
		effects.TargetWrites = err == nil && out.Status != "not-needed" || errors.As(err, &applied) && applied.NamespaceApplied()
		if err != nil {
			return effects, err
		}
	}
	// Exact fixed recovery validates that pair's marker identity, native
	// policy and complete inventory. It grants no exception for other markers.
	if err := o.checkRecordRecoveryInventory(ctx); err != nil {
		return effects, err
	}
	visible, input, err := o.store.SelectPublicationInput(ctx, proposal, proposal.Path, strictjson.MaxBytes)
	if err != nil {
		if state.Record == nil {
			if _, absent := o.store.EntryKind(proposal.Path); !errors.Is(absent, fs.ErrNotExist) {
				return effects, errors.Join(safeio.ErrChanged, err, absent)
			}
		} else {
			_, before, beforeErr := o.store.SelectPublicationInput(ctx, *state.Record, state.Record.Path, strictjson.MaxBytes)
			if beforeErr != nil {
				return effects, errors.Join(err, beforeErr)
			}
			if beforeErr = errors.Join(before.Check(ctx, o.store, state.Record.Path), before.Close()); beforeErr != nil {
				return effects, beforeErr
			}
		}
		err = o.store.RestorePreviousPublication(ctx, proposal, state.Record)
		var applied interface{ NamespaceApplied() bool }
		effects.TargetWrites = effects.TargetWrites || err == nil || errors.As(err, &applied) && applied.NamespaceApplied()
		if err != nil {
			return effects, err
		}
		visible, input, err = o.store.SelectPublicationInput(ctx, proposal, proposal.Path, strictjson.MaxBytes)
	}
	if err != nil {
		return effects, err
	}
	if err := errors.Join(o.validateProposedRecord(ctx, visible), input.Close()); err != nil {
		return effects, err
	}
	return effects, o.confirmRecord(ctx, visible)
}

func (o *windowsCurrentCleanupOwner) validateProposedRecord(ctx context.Context, raw []byte) error {
	c := o.state.Cleanup
	if c == nil {
		return safeio.ErrChanged
	}
	if c.Progress != nil && c.Progress.RootRemoved {
		return o.validateFinalRecord(ctx, raw)
	}
	return validateInitialCleanupRecord(raw, c.Version, o.store.Fingerprint())
}

func (o *windowsCurrentCleanupOwner) checkCleanupRecovery(ctx context.Context) error {
	c := o.state.Cleanup
	if c == nil || c.Complete || c.Record == nil || c.Proposal != nil {
		return safeio.ErrChanged
	}
	known := false
	for _, p := range o.state.Releases {
		if reflect.DeepEqual(p, c.Version) {
			known = true
		}
	}
	if !known || o.state.Current.TargetRoot == c.Location.Source {
		return safeio.ErrChanged
	}
	if err := o.checkCleanupImage(ctx); err != nil {
		return err
	}
	if err := o.checkRecordRecoveryInventory(ctx); err != nil {
		return err
	}
	if err := o.cleanupRecordGarbage(ctx); err != nil {
		return err
	}
	return o.checkPhysicalCleanup(ctx)
}

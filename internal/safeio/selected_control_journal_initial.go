package safeio

import (
	"context"
	"errors"
	"io/fs"
)

// RecoverFixedInitialPublication qualifies an ordinary first publication from
// its exact producer-issued proposal. Ordinary exclusive publication links are
// terminal immediately and have no fixed replacement journal. Any pending
// record is therefore preserved/refused instead of being recovered by path.
// The caller's trusted intent must independently establish original absence.
func (s *Store) RecoverFixedInitialPublication(ctx context.Context, after PublicationProof) (out FixedOutcome, returned error) {
	defer func() { out, returned = projectFixedGateOutcome(out, returned) }()
	out = FixedOutcome{Target: after.Path, Status: "initial-unpublished"}
	fail := func(err error) (FixedOutcome, error) {
		out.RecoveryRequired = true
		return out, &FixedError{Outcome: out, Cause: err}
	}
	if err := validatePublication(after, s); err != nil {
		return out, err
	}
	if after.Mode != 0600 || after.NativeProfile != "" {
		return out, errors.New("initial recovery requires an exact private ordinary publication")
	}
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return out, err
	}
	_, anchor, err := s.SelectPublicationAnchorInput(ctx, after, 64*1024*1024)
	anchorMissing := errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrChanged) && !errors.Is(err, ErrFixedPending)
	if err != nil && !anchorMissing {
		return fail(err)
	}
	var pin *inputPin
	if !anchorMissing {
		defer func() { returned = errors.Join(returned, anchor.Close()) }()
		pin, err = anchor.pin(s, after.Anchor, 64*1024*1024)
		if err != nil {
			return fail(err)
		}
		defer func() { returned = errors.Join(returned, pin.release()) }()
	}
	parent, name, err := s.parent(after.Path, false)
	if err != nil {
		return fail(err)
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	id, err := removalDirectoryID(parent)
	if err != nil || id != after.ParentID {
		return fail(errors.Join(ErrChanged, err))
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, after.Path, parent)
	if err != nil {
		return fail(err)
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return fail(err)
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	if err := fence(); err != nil {
		return fail(err)
	}
	records, err := fixedRecordNames(ctx, parent, name, 17)
	if err != nil || len(records) != 0 {
		return fail(errors.Join(ErrFixedConflict, err))
	}
	_, anchorName := splitRelative(after.Anchor)
	if !anchorMissing {
		if err := pin.checkAt(ctx, parent, anchorName); err != nil {
			return fail(err)
		}
	}
	if _, err := parent.Lstat(name); errors.Is(err, fs.ErrNotExist) {
		return out, fence()
	} else if err != nil {
		return fail(err)
	}
	if anchorMissing {
		return fail(ErrChanged)
	}
	if err := s.checkPublicationUngated(ctx, after); err != nil {
		return fail(err)
	}
	out.Published, out.Committed = true, true
	out.Status = "initial-committed-durability-unconfirmed"
	if err := s.fixedProbe("initial-publication-observed", parent, name); err != nil {
		return fail(err)
	}
	if err := pin.checkAt(ctx, parent, anchorName); err != nil {
		return fail(err)
	}
	pin.state.mu.Lock()
	if pin.state.closed {
		err = ErrChanged
	} else {
		err = syncHeldPublication(pin.state.input.file)
	}
	pin.state.mu.Unlock()
	if err != nil {
		return fail(err)
	}
	if err := syncDirectory(parent); err != nil {
		return fail(err)
	}
	out.Durable = true
	out.Status = "initial-committed"
	if err := s.fixedProbe("initial-publication-durable", parent, name); err != nil {
		return fail(err)
	}
	if err := fence(); err != nil {
		return fail(err)
	}
	if err := s.checkPublicationUngated(ctx, after); err != nil {
		return fail(err)
	}
	return out, nil
}

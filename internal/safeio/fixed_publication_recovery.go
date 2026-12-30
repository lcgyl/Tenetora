package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// RecoverFixedPublication settles only the ordinary replacement identified by
// the caller's durably retained Before and proposal After proofs. The proposal
// need not yet have reached its public name. No pending record is a successful
// not-needed result; callers still check the resulting publication themselves.
// Retained publications continue to require their domain finalizer.
func (s *Store) RecoverFixedPublication(ctx context.Context, before, after PublicationProof) (FixedOutcome, error) {
	if err := validatePublication(before, s); err != nil {
		return FixedOutcome{Target: before.Path}, errors.Join(ErrFixedConflict, err)
	}
	if err := validatePublication(after, s); err != nil {
		return FixedOutcome{Target: before.Path}, errors.Join(ErrFixedConflict, err)
	}
	if before.Path != after.Path || before.ParentID != after.ParentID {
		return FixedOutcome{Target: before.Path}, ErrFixedConflict
	}
	pair := &fixedPublicationPair{before: before, after: after, targetHash: s.fixedTargetHash(before.Path)}
	return s.recoverFixed(ctx, before.Path, pair)
}

type fixedPublicationPair struct {
	before, after PublicationProof
	targetHash    string
}

func (p *fixedPublicationPair) check(journal fixedJournal) error {
	if p == nil {
		return nil
	}
	if journal.IntentSHA != "" {
		return ErrFixedFinalizerRequired
	}
	_, name := splitRelative(p.before.Path)
	if !journal.PriorPresent || journal.ParentID != p.before.ParentID || journal.Target != name || journal.TargetHash != p.targetHash || !publicationMatchesVersion(p.before, journal.Previous) || !publicationMatchesVersion(p.after, journal.Proposal) {
		return ErrFixedConflict
	}
	return nil
}

func (p *fixedPublicationPair) checkReceipt(receipt fixedCleanupReceipt) error {
	if p == nil {
		return nil
	}
	if err := p.check(receipt.Journal); err != nil {
		return err
	}
	version := publicationVersion(p.before)
	if receipt.Outcome.Committed {
		version = publicationVersion(p.after)
	}
	state := receipt.TargetState
	if state.Kind != "regular" || state.ID != version.ID || state.SHA != version.SHA || state.Mode != version.Mode || state.NativeProfile != version.NativeProfile || version.Generation != "" && state.Generation != version.Generation {
		return ErrFixedConflict
	}
	return nil
}

func (p *fixedPublicationPair) checkState(ctx context.Context, parent, private *os.Root, name string, journal fixedJournal) error {
	if p == nil {
		return nil
	}
	if err := matchFileVersionAt(ctx, private, "proposal", journal.Proposal, 64*1024*1024); err != nil {
		return err
	}
	_, err := private.Lstat("previous")
	previous := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if previous {
		if err := matchFileVersionAt(ctx, private, "previous", journal.Previous, 64*1024*1024); err != nil {
			return err
		}
	}
	expected := journal.Previous
	if previous {
		expected = journal.Proposal
	}
	if err := matchFileVersionAt(ctx, parent, name, expected, 64*1024*1024); err != nil {
		// A capture may have removed the public name before the proposal link.
		if previous && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return nil
}

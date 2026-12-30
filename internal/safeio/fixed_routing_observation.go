package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// PendingFixedRouting is a read-only hint for locating a domain's original
// owner. Its bytes and marker never confer domain ownership or repair rights.
// A caller must authenticate its own owner/request and original publication
// pair, then separately revalidate that pair in RecoverFixedPublication.
type PendingFixedRouting struct {
	store   *Store
	target  string
	journal fixedJournal
	raw     []byte
}

func (o *PendingFixedRouting) Bytes() []byte {
	if o == nil {
		return nil
	}
	return append([]byte(nil), o.raw...)
}

func (o *PendingFixedRouting) MatchPublications(before, after PublicationProof) error {
	if o == nil || o.store == nil || before.Path != o.target || after.Path != o.target {
		return ErrFixedConflict
	}
	if err := errors.Join(validatePublication(before, o.store), validatePublication(after, o.store)); err != nil {
		return err
	}
	if before.ParentID != after.ParentID {
		return ErrFixedConflict
	}
	pair := fixedPublicationPair{before: before, after: after, targetHash: o.store.fixedTargetHash(o.target)}
	return pair.check(o.journal)
}

// ObservePendingFixedRouting only reads a bounded original-version candidate
// from one exact ordinary pending replacement. No mutating context escapes and
// ambiguous, retained-domain or foreign-restored records are not admitted.
func (s *Store) ObservePendingFixedRouting(ctx context.Context, target string, limit int64) (_ *PendingFixedRouting, returned error) {
	parts, err := components(target)
	if err != nil || len(parts) != 1 || limit <= 0 || limit > 1024*1024 {
		return nil, ErrChanged
	}
	parent, name, err := s.parent(target, false)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	release, err := fixedGate(ctx, parent, false)
	if err != nil {
		return nil, err
	}
	defer func() { returned = mergeCompletion(returned, release()) }()
	names, err := fixedRecordNames(ctx, parent, name, 2)
	if err != nil {
		return nil, err
	}
	if len(names) != 1 {
		return nil, ErrFixedConflict
	}
	record, err := s.readFixedRecoveryRecord(ctx, parent, target, name, names[0], nil)
	if err != nil {
		return nil, err
	}
	if record.exchange != nil {
		record.close()
		return nil, ErrFixedConflict
	}
	defer func() { returned = errors.Join(returned, closeFixedObservedRecord(&record)) }()
	journal := record.journal
	if record.receipt != nil {
		if record.receipt.Outcome.Status == "restored-foreign" {
			return nil, ErrFixedConflict
		}
		journal = record.receipt.Journal
	}
	if journal.Format != fixedFormat || journal.IntentSHA != "" || !journal.PriorPresent || journal.Target != name || journal.TargetHash != s.fixedTargetHash(target) ||
		journal.Previous.Mode != 0600 || journal.Proposal.Mode != 0600 || journal.Previous.NativeProfile != "" || journal.Proposal.NativeProfile != "" {
		return nil, ErrFixedConflict
	}
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != journal.ParentID {
		return nil, errors.Join(ErrFixedConflict, err)
	}
	type location struct {
		root    *os.Root
		name    string
		version fixedVersion
	}
	var candidates []location
	if record.private != nil {
		candidates = append(candidates, location{record.private, "proposal", journal.Proposal})
	}
	candidates = append(candidates, location{parent, name, journal.Proposal}, location{parent, name, journal.Previous})
	if record.private != nil {
		candidates = append(candidates, location{record.private, "previous", journal.Previous})
	}
	for _, candidate := range candidates {
		raw, input, err := selectPrivateFileVersion(ctx, candidate.root, candidate.name, limit, candidate.version)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrChanged) {
				continue
			}
			return nil, err
		}
		if input == nil {
			return nil, ErrChanged
		}
		closeErr := input.retainedInput.Close()
		if closeErr != nil {
			return nil, closeErr
		}
		return &PendingFixedRouting{store: s, target: target, journal: journal, raw: append([]byte(nil), raw...)}, ctx.Err()
	}
	return nil, ErrFixedConflict
}

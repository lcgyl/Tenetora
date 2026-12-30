package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
)

type exchangeCleanupBatchKey struct{}

type deferredExchangeCleanup struct {
	path    string
	state   *exchangeRecovery
	outcome FixedOutcome
}

type DigestReplacement struct {
	Path, SHA256 string
	Content      []byte
}

// ReplaceExistingPairIfDigest writes the second file only after the first
// publication is durable. The caller holds the writer lock for both files.
// Private APFS exchanges in one directory can share their cleanup barriers.
func (s *Store) ReplaceExistingPairIfDigest(ctx context.Context, first, second DigestReplacement, limit int64) (secondUpdated bool, firstErr, secondErr error) {
	firstDir, _ := splitRelative(first.Path)
	secondDir, _ := splitRelative(second.Path)
	if runtime.GOOS != "darwin" || firstDir != secondDir || strings.EqualFold(first.Path, second.Path) {
		if err := s.ReplaceExistingIfDigest(ctx, first.Path, first.SHA256, first.Content, limit); err != nil {
			return false, err, nil
		}
		secondErr = s.ReplaceExistingIfDigest(ctx, second.Path, second.SHA256, second.Content, limit)
		return secondErr == nil, nil, secondErr
	}
	var batch []deferredExchangeCleanup
	batched := context.WithValue(ctx, exchangeCleanupBatchKey{}, &batch)
	firstErr = s.ReplaceExistingIfDigest(batched, first.Path, first.SHA256, first.Content, limit)
	if firstErr != nil {
		return false, firstErr, nil
	}
	defer func() {
		for _, op := range batch {
			op.state.close()
		}
	}()
	secondErr = s.ReplaceExistingIfDigest(batched, second.Path, second.SHA256, second.Content, limit)
	if len(batch) > 0 {
		failures, cleanupErr := s.finishFixedExchangeBatch(ctx, batch)
		for i, op := range batch {
			var failure error
			if cleanupErr != nil && HasGateCompletionFailure(cleanupErr) && i < len(failures) && failures[i] != nil {
				failure = failures[i]
			} else if cleanupErr != nil {
				failure = fixedFailure(op.outcome, cleanupErr)
			} else {
				failure = failures[i]
			}
			if op.path == first.Path {
				firstErr = failure
			} else {
				secondErr = errors.Join(secondErr, failure)
			}
		}
	}
	return secondErr == nil, firstErr, secondErr
}

func (s *Store) verifyDeferredFixedExchange(ctx context.Context, parent *os.Root, op deferredExchangeCleanup) (returned error) {
	fence, closeFence, err := s.fixedRecoveryFence(ctx, op.path, parent)
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	j := op.state.journal
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != j.ParentID {
		return errors.Join(ErrChanged, err)
	}
	marker := fixedMarker(j.Target)
	return errors.Join(fence(),
		op.state.prepare.check(ctx, parent, marker, 4096),
		op.state.terminal.check(ctx, parent, fixedCleanupMarker(marker), 4096),
		matchFileVersionAt(ctx, parent, j.Target, j.Proposal, 64*1024*1024),
		matchFileVersionAt(ctx, parent, j.Slot, j.Previous, 64*1024*1024))
}

func (s *Store) finishFixedExchangeBatch(ctx context.Context, batch []deferredExchangeCleanup) (failures []error, returned error) {
	defer func() {
		if !HasGateCompletionFailure(returned) {
			return
		}
		if len(failures) < len(batch) {
			failures = make([]error, len(batch))
		}
		for i, op := range batch {
			outcome := op.outcome
			if observed, ok := FixedOutcomeFromError(failures[i]); ok {
				outcome = observed
			}
			outcome.Durable = false
			failures[i] = &FixedError{Outcome: outcome, Cause: errors.Join(failures[i], returned)}
		}
	}()

	parent, _, err := s.parent(batch[0].path, false)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	directory, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	type cleanup struct {
		index                         int
		retire, check, closeSelection func() error
	}
	failures = make([]error, len(batch))
	var prepared []cleanup
	defer func() {
		for _, op := range prepared {
			if closeErr := op.closeSelection(); closeErr != nil {
				failures[op.index] = errors.Join(failures[op.index], fixedFailure(batch[op.index].outcome, closeErr))
			}
		}
	}()
	for i, op := range batch {
		retire, check, closeSelection, err := s.prepareFixedExchangeCleanup(ctx, parent, op.path, op.state, op.outcome, false)
		if err != nil {
			failures[i] = err
			continue
		}
		prepared = append(prepared, cleanup{i, retire, check, closeSelection})
	}
	if len(prepared) == 0 {
		return failures, nil
	}
	// Both publications are durable already. Each terminal record remains
	// until its own retired files and prepare record have been flushed.
	if err := directory.Sync(); err != nil {
		for _, op := range prepared {
			failures[op.index] = fixedFailure(batch[op.index].outcome, err)
		}
		return failures, nil
	}
	var retired []cleanup
	for _, op := range prepared {
		if err := op.retire(); err != nil {
			failures[op.index] = fixedFailure(batch[op.index].outcome, err)
			continue
		}
		retired = append(retired, op)
	}
	if len(retired) == 0 {
		return failures, nil
	}
	syncErr := directory.Sync()
	for _, op := range retired {
		outcome := batch[op.index].outcome
		if syncErr != nil {
			failures[op.index] = fixedFailure(outcome, syncErr)
		} else if err := op.check(); err != nil {
			outcome.Status = "committed-output-changed"
			if cancellation := ctx.Err(); cancellation != nil && errors.Is(err, cancellation) && !errors.Is(err, ErrChanged) {
				outcome.Status = "committed-cancelled"
			}
			outcome.RecoveryRequired, outcome.RecoveryPath = false, ""
			failures[op.index] = &FixedError{Outcome: outcome, Cause: err}
		} else {
			outcome.Status = "committed"
			outcome.RecoveryRequired, outcome.RecoveryPath = false, ""
		}
		batch[op.index].outcome = outcome
	}
	return failures, nil
}

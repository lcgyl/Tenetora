package statepublication

import (
	"bytes"
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Recover is an explicit mutating boundary called under the original domain
// lock. It recovers transaction facts and files, never replays business logic.
func Recover(ctx context.Context, store *safeio.Store, c Config) (returned error) {
	result := Result{Publication: safeio.FixedOutcome{Target: c.Target}}
	var active intent
	defer func() {
		if returned == nil {
			return
		}
		if actual, ok := ResultFromError(returned); ok {
			result = actual
		}
		result.Publication.RecoveryRequired = true
		if result.Publication.Committed && active.Binding.ID != "" {
			result.Raw, result.Body = proposedWire(active), active.Body
		}
		returned = &RecoveryError{Result: result, Cause: returned}
	}()
	if err := c.validate(); err != nil {
		return err
	}
	if _, err := store.RecoverRemovals(ctx, intentParent(c)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := history.RecoverKnownView(ctx, store); err != nil {
		return err
	}
	i, _, present, err := readIntent(ctx, store, c)
	if err != nil {
		return err
	}
	if !present {
		// Ordinary recovery is allowed only for an ordinary older writer. The
		// fixed engine itself refuses any retained decision without its intent.
		result.Publication, err = store.RecoverFixed(ctx, c.Target)
		return err
	}
	active = i
	result = Result{IntentSHA: i.sha(), Publication: safeio.FixedOutcome{Target: c.Target, RecoveryRequired: true}}
	snapshot, err := history.ReadRetainedAuthority(ctx, store)
	if err != nil {
		_, err = fail(result, err)
		return err
	}
	f, err := inspectFactsContext(ctx, snapshot, store.Fingerprint(), c)
	if err != nil {
		_, err = fail(result, err)
		return err
	}
	candidate, found, err := findCandidate(i, snapshot)
	if err != nil {
		_, err = fail(result, err)
		return err
	}
	for sha := range f.candidates {
		if sha != i.sha() {
			if _, settled := f.terminals[sha]; !settled {
				_, err = fail(result, ErrConflict)
				return err
			}
		}
	}
	if !found {
		// Planned identity is not a genuine event. A missing candidate cannot
		// justify a state change or a fabricated aborted history entry.
		if err := priorMatches(ctx, store, c, i, snapshot, f); err != nil {
			_, err = fail(result, err)
			return err
		}
		if _, err := store.EntryKind(candidatePath(c)); !errors.Is(err, fs.ErrNotExist) {
			_, err = fail(result, ErrConflict)
			return err
		}
		return retire(ctx, store, c, i, nil)
	}
	result.Candidate = candidate
	if err := bindCandidate(ctx, store, c, i, candidate); err != nil {
		_, err = fail(result, err)
		return err
	}
	outcome, finalizeErr := finalize(ctx, store, c, i, candidate, &result)
	result.Publication = outcome
	if finalizeErr != nil {
		_, err = fail(result, finalizeErr)
		return err
	}
	if outcome.Status == "not-needed" {
		if priorFact, settled := f.terminals[i.sha()]; settled {
			// A death after fixed cleanup but before retiring the active intent
			// is closed by the exact original durable terminal fact, not a label.
			event := f.events[i.sha()]
			confirmed, err := history.ConfirmRetainedEvent(ctx, store, event.Body.EventID, event.SHA256)
			if err != nil || !confirmed.Committed || !confirmed.Durable {
				_, err = fail(result, errors.Join(err, ErrPending))
				return err
			}
			var validationErr error
			if priorFact.Decision == "aborted" {
				validationErr = priorMatches(ctx, store, c, i, snapshot, f)
			} else {
				current, err := currentFromFacts(store, c, Loaded{Journal: snapshot}, f)
				if err != nil || !current.Present || hash(current.Raw) != i.Binding.WireSHA {
					validationErr = errors.Join(err, ErrConflict)
				}
			}
			if validationErr != nil {
				_, err = fail(result, validationErr)
				return err
			}
		} else {
			// This is specifically the candidate-before-fixed-writer gap. It is
			// safe only with the matched native intent/cursor/candidate, exact
			// authenticated prior and absence of any conflicting terminal fact.
			// A missing FS journal by itself supplies none of those facts.
			if err := priorMatches(ctx, store, c, i, snapshot, f); err != nil {
				_, err = fail(result, err)
				return err
			}
			proof := hash(marshal(struct {
				Format, IntentSHA, PriorSHA, ProposalSHA string
			}{"tenetora-go-prewriter-abort-v1", i.sha(), i.Binding.PriorSHA, i.Binding.WireSHA}))
			value := terminal{i.Binding, i.sha(), candidate.Body.EventID, candidate.SHA256, "aborted", proof, i.Binding.WireSHA, true}
			if err := terminalEvent(ctx, store, c, i, candidate, value, &result); err != nil {
				_, err = fail(result, err)
				return err
			}
		}
	}
	return retire(ctx, store, c, i, &candidate)
}

func samePrior(i intent, current Loaded) bool {
	return current.Present == i.Binding.PriorPresent && current.Revision == i.Binding.PriorRevision && (!current.Present || hash(current.Raw) == i.Binding.PriorSHA)
}

func priorMatches(ctx context.Context, store *safeio.Store, c Config, i intent, snapshot history.Snapshot, f facts) error {
	if i.Binding.Recovery {
		// Validate the exact corrupt input and its immutable backup without
		// interpreting that input as a business state or lowering commit floor.
		var authority string
		for _, fact := range f.terminals {
			if fact.Decision == "committed" && fact.Binding.Revision == f.floor {
				authority = fact.WireSHA
			}
		}
		if f.floor != i.Binding.PriorRevision || authority != i.Binding.AuthoritySHA {
			return ErrConflict
		}
		raw, err := store.ReadFile(c.Target, maxIntentBytes)
		if !i.Binding.PriorPresent {
			if !errors.Is(err, fs.ErrNotExist) {
				return ErrConflict
			}
			return nil
		}
		backup, backupErr := privateRecord(ctx, store, i.Binding.BackupPath, maxIntentBytes)
		if err != nil || backupErr != nil || hash(raw) != i.Binding.PriorSHA || !bytes.Equal(raw, backup) {
			return ErrConflict
		}
		return nil
	}
	current, err := currentFromFacts(store, c, Loaded{Journal: snapshot}, f)
	if err != nil || !samePrior(i, current) {
		return errors.Join(err, ErrConflict)
	}
	if current.Present && !bytes.Equal(current.Raw, marshal(wire{c.Format, current.Body, hash(current.Body), current.Candidate.Body.EventID})) {
		return ErrConflict
	}
	return nil
}

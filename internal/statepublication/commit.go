package statepublication

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func fail(result Result, cause error) (Result, error) {
	result.Publication.RecoveryRequired = result.Publication.RecoveryRequired || result.IntentSHA != "" && !result.FactDurable
	return result, &Error{result, cause}
}

// Commit is called under the existing domain lock with the business input
// loaded before deriving its proposal. The prepared callback writes only the
// native intent while history owns its lock; it never reenters history.
func Commit(ctx context.Context, store *safeio.Store, c Config, prior Loaded, owner, session string, build func(uint64) (Draft, error), validate func(history.Snapshot) error, afterCandidate func() error) (Result, error) {
	result := Result{Publication: safeio.FixedOutcome{Target: c.Target}}
	if c.validate() != nil || build == nil {
		return result, ErrConflict
	}
	if _, err := history.RecoverKnownView(ctx, store); err != nil {
		return result, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, err
	}
	var prepared intent
	event, appendErr := history.AppendPreparedChecked(ctx, store, owner, session, c.CandidateKind, func(snapshot history.Snapshot, identity history.PreparedIdentity) (json.RawMessage, error) {
		current, err := LoadLocked(ctx, store, c, &snapshot)
		if prior.Recovery {
			current, err = replacementInput(ctx, store, c, snapshot, true)
		}
		if err != nil || current.Present != prior.Present || current.Revision != prior.Revision || current.Recovery != prior.Recovery || current.AuthoritySHA != prior.AuthoritySHA || current.BackupPath != prior.BackupPath || !bytes.Equal(current.Raw, prior.Raw) {
			return nil, ErrConflict
		}
		if validate != nil {
			if err := validate(snapshot); err != nil {
				return nil, err
			}
		}
		draft, err := build(identity.Sequence)
		if err != nil {
			return nil, err
		}
		revision, err := revisionOf(draft.Body)
		if err != nil || revision != prior.Revision+1 || len(draft.Body) > strictjson.MaxBytes-1024 || identity.RootFingerprint != store.Fingerprint() || identity.OwnerID != owner || identity.SessionID != session {
			return nil, ErrConflict
		}
		metadata, err := canonicalMetadata(draft.Metadata)
		if err != nil {
			return nil, err
		}
		sequence, id, sha, err := cursor(snapshot)
		if err != nil {
			return nil, err
		}
		priorSHA := ""
		if prior.Present {
			priorSHA = hash(prior.Raw)
		}
		prepared = intent{Binding: binding{Format: Format, ID: "spg-" + hex.EncodeToString(nonce[:]), Root: store.Fingerprint(), Domain: c.Domain, Target: c.Target, WireFormat: c.Format, PriorPresent: prior.Present, PriorSHA: priorSHA, PriorRevision: prior.Revision, ProposalSHA: hash(draft.Body), Revision: revision, MetadataSHA: hash(metadata), CandidateKind: c.CandidateKind, Owner: owner, Session: session, CursorSequence: sequence, CursorEventID: id, CursorEventSHA: sha, EventID: identity.EventID, Sequence: identity.Sequence, Timestamp: identity.Timestamp}, Body: append([]byte{}, draft.Body...), Metadata: metadata}
		prepared.Binding.Recovery, prepared.Binding.AuthoritySHA, prepared.Binding.BackupPath = prior.Recovery, priorSHA, prior.BackupPath
		if prior.Recovery {
			prepared.Binding.AuthoritySHA = prior.AuthoritySHA
		}
		prepared.Binding.WireSHA = hash(proposedWire(prepared))
		if validateIntent(prepared, store.Fingerprint(), c) != nil {
			return nil, ErrConflict
		}
		data, err := candidateData(prepared)
		if err != nil {
			return nil, err
		}
		if err := validateCandidateBinding(prepared.Binding, prepared.sha(), history.Event{Body: history.Body{Sequence: identity.Sequence, EventID: identity.EventID, Timestamp: identity.Timestamp, RootFingerprint: identity.RootFingerprint, OwnerID: owner, SessionID: session, Kind: c.CandidateKind, Data: data}}); err != nil {
			return nil, err
		}
		if err := store.EnsureDirectory(ctx, intentParent(c)); err != nil {
			return nil, err
		}
		mode, err := store.EntryKind(intentParent(c))
		if err != nil || mode.Perm() != 0700 {
			return nil, ErrConflict
		}
		if err := publicationProbe(ctx, c, "before-intent"); err != nil {
			return nil, err
		}
		result.IntentSHA = prepared.sha()
		if err := store.PublishNewContext(ctx, c.IntentPath, marshal(prepared)); err != nil {
			return nil, err
		}
		if err := publicationProbe(ctx, c, "after-intent"); err != nil {
			return nil, err
		}
		return data, nil
	})
	if appendErr != nil {
		// Even an irreversible raw append is not a business state commit.
		// Recovery uses the prepared identity and authenticated original ledger.
		return fail(result, appendErr)
	}
	result.Candidate = event
	if result.IntentSHA == "" || event.Body.EventID != prepared.Binding.EventID {
		return fail(result, ErrConflict)
	}
	confirmed, err := history.ConfirmRetainedEvent(ctx, store, event.Body.EventID, event.SHA256)
	if err != nil || !confirmed.Committed || !confirmed.Durable {
		return fail(result, errors.Join(err, ErrPending))
	}
	if err := bindCandidate(ctx, store, c, prepared, event); err != nil {
		return fail(result, err)
	}
	if err := publicationProbe(ctx, c, "after-candidate"); err != nil {
		return fail(result, err)
	}
	if afterCandidate != nil {
		if err := afterCandidate(); err != nil {
			return fail(result, err)
		}
	}
	if err := publicationProbe(ctx, c, "before-filesystem"); err != nil {
		return fail(result, err)
	}
	outcome, publicationErr := store.PublishFixedRetained(ctx, c.Target, prepared.sha(), prepared.Binding.PriorSHA, prepared.Binding.PriorPresent, proposedWire(prepared))
	result.Publication = outcome
	if outcome.Committed {
		result.Raw, result.Body = proposedWire(prepared), prepared.Body
	}
	if err := publicationProbe(ctx, c, "after-filesystem"); err != nil {
		return fail(result, errors.Join(publicationErr, err))
	}
	if publicationErr != nil && !outcome.Committed {
		return fail(result, publicationErr)
	}
	finalOutcome, finalizeErr := finalize(ctx, store, c, prepared, event, &result)
	if finalOutcome.Target != "" {
		result.Publication = mergeKnownPublication(result.Publication, finalOutcome)
	}
	if result.Publication.Committed {
		result.Raw, result.Body = proposedWire(prepared), prepared.Body
	}
	if finalizeErr == nil {
		finalizeErr = retire(ctx, store, c, prepared, &event)
	}
	if finalizeErr != nil {
		result.Publication.RecoveryRequired = true
	}
	if err := errors.Join(publicationErr, finalizeErr); err != nil {
		return fail(result, err)
	}
	return result, nil
}

func mergeKnownPublication(previous, next safeio.FixedOutcome) safeio.FixedOutcome {
	// Finalization can fail before it can reauthenticate pending metadata.
	// That uncertainty cannot erase this same operation's already-observed
	// irreversible publication or its earlier persistence confirmation.
	next.Committed = next.Committed || previous.Committed
	next.Published = next.Published || previous.Published
	next.Durable = next.Durable || previous.Durable
	if next.Target == "" {
		next.Target = previous.Target
	}
	if next.RecoveryRequired && next.RecoveryPath == "" {
		next.RecoveryPath = previous.RecoveryPath
	}
	return next
}

// terminalEvent appends at most one exact terminal fact. A returned event or
// readable byte sequence is insufficient for cleanup: raw ledger durability
// is explicitly confirmed under history's own lock, without appending again.
func terminalEvent(ctx context.Context, store *safeio.Store, c Config, i intent, candidate history.Event, value terminal, result *Result) error {
	var selected history.Event
	if err := publicationProbe(ctx, c, "before-terminal-fact"); err != nil {
		return err
	}
	event, appendErr := history.AppendPreparedChecked(ctx, store, i.Binding.Owner, i.Binding.Session, TerminalKind, func(snapshot history.Snapshot, _ history.PreparedIdentity) (json.RawMessage, error) {
		f, err := inspectFactsContext(ctx, snapshot, store.Fingerprint(), c)
		if err != nil {
			return nil, err
		}
		found, exists, err := findCandidate(i, snapshot)
		if err != nil || !exists || found.Body.EventID != candidate.Body.EventID || found.SHA256 != candidate.SHA256 {
			return nil, ErrConflict
		}
		if prior, exists := f.terminals[i.sha()]; exists {
			if !bytes.Equal(marshal(prior), marshal(value)) {
				return nil, ErrConflict
			}
			selected = f.events[i.sha()]
			return nil, errAlreadySettled
		}
		return marshal(value), nil
	})
	if errors.Is(appendErr, errAlreadySettled) {
		event, appendErr = selected, nil
	}
	if event.Body.EventID == "" {
		return errors.Join(appendErr, ErrPending)
	}
	outcome, err := history.ConfirmRetainedEvent(ctx, store, event.Body.EventID, event.SHA256)
	result.FactCommitted = outcome.Committed
	result.FactDurable = outcome.Durable
	if err != nil || !outcome.Committed || !outcome.Durable {
		return errors.Join(appendErr, err, ErrPending)
	}
	if err := publicationProbe(ctx, c, "after-terminal-fact"); err != nil {
		return err
	}
	// The actual raw terminal fact is committed and fsync-confirmed. A failed
	// derived view cannot turn it back into an uncommitted business decision.
	return nil
}

var errAlreadySettled = errors.New("matching publication terminal fact already exists")

func finalize(ctx context.Context, store *safeio.Store, c Config, i intent, candidate history.Event, result *Result) (safeio.FixedOutcome, error) {
	return store.FinalizeFixedRetained(ctx, c.Target, i.sha(), func(decision safeio.FixedDecision) error {
		if decision.IntentSHA != i.sha() || decision.Target != c.Target || decision.PriorPresent != i.Binding.PriorPresent || decision.PriorSHA != i.Binding.PriorSHA || decision.ProposalSHA != i.Binding.WireSHA || !digestPattern.MatchString(decision.DecisionSHA) || (decision.Status != "committed" && decision.Status != "aborted") || (decision.Status == "committed") != decision.Outcome.Committed || decision.Status == "committed" && !decision.Outcome.Durable {
			return ErrConflict
		}
		value := terminal{i.Binding, i.sha(), candidate.Body.EventID, candidate.SHA256, decision.Status, decision.DecisionSHA, i.Binding.WireSHA, decision.Outcome.Durable}
		return terminalEvent(ctx, store, c, i, candidate, value, result)
	})
}

// A zero-candidate intent is retired without fabricating a business abort.
// Existing removal journals live only in this dedicated intent directory.
func retire(ctx context.Context, store *safeio.Store, c Config, i intent, candidate *history.Event) error {
	if err := publicationProbe(ctx, c, "before-candidate-cleanup"); err != nil {
		return err
	}
	raw, err := privateRecord(ctx, store, candidatePath(c), 4096)
	if err == nil {
		if candidate == nil {
			return ErrConflict
		}
		expected := marshal(candidateBinding{i.sha(), candidate.Body.EventID, candidate.SHA256, candidate.Body.Sequence})
		if candidate.Body.EventID != i.Binding.EventID || candidate.Body.Sequence != i.Binding.Sequence || !bytes.Equal(raw, expected) {
			return ErrConflict
		}
		if err = store.RemoveIfDigest(ctx, candidatePath(c), hash(expected), 4096); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	} else if candidate != nil {
		return ErrConflict
	}
	if err := publicationProbe(ctx, c, "before-intent-cleanup"); err != nil {
		return err
	}
	if _, err := store.EntryKind(candidatePath(c)); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		return ErrConflict
	}
	return store.RemoveIfDigest(ctx, c.IntentPath, hash(marshal(i)), maxIntentBytes)
}

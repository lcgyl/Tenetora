package statepublication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"sort"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type facts struct {
	candidates map[string]history.Event
	terminals  map[string]terminal
	events     map[string]history.Event
	floor      uint64
}

// CandidateValidator is an immutable per-snapshot/domain authority index.
// It has no global cache, current-state I/O or persistent side effects.
type CandidateValidator struct {
	config Config
	facts  facts
	byID   map[string]string
}

func PrepareCandidateValidator(ctx context.Context, snapshot history.Snapshot, c Config) (*CandidateValidator, error) {
	if err := ctx.Err(); err != nil { return nil, err }
	if c.validate() != nil {
		return nil, ErrConflict
	}
	root := ""
	if len(snapshot.Events) > 0 {
		root = snapshot.Events[0].Body.RootFingerprint
		if root == "" {
			return nil, ErrConflict
		}
	}
	for _, event := range snapshot.Events {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if event.Body.RootFingerprint != root {
			return nil, ErrConflict
		}
	}
	parsed, err := inspectFactsContext(ctx, snapshot, root, c)
	if err != nil {
		return nil, err
	}
	value := &CandidateValidator{config: c, facts: parsed, byID: map[string]string{}}
	for sha, event := range parsed.candidates {
		if err := ctx.Err(); err != nil { return nil, err }
		value.byID[event.Body.EventID] = sha
	}
	return value, nil
}
func (v *CandidateValidator) Validate(candidateEventID string, revision uint64, bodySHA string) (history.Event, error) {
	if v == nil || revision == 0 || !digestPattern.MatchString(bodySHA) {
		return history.Event{}, ErrConflict
	}
	sha, exists := v.byID[candidateEventID]
	if !exists {
		return history.Event{}, ErrConflict
	}
	event := v.facts.candidates[sha]
	terminal, settled := v.facts.terminals[sha]
	if !settled {
		return history.Event{}, ErrPending
	}
	if terminal.Decision != "committed" || terminal.CandidateID != candidateEventID || terminal.Binding.Revision != revision || terminal.Binding.ProposalSHA != bodySHA {
		return history.Event{}, ErrConflict
	}
	return event, nil
}

// ValidateCommittedCandidate preserves the single-source convenience API.
// Batch readers prepare one index and reuse its identical terminal checks.
func ValidateCommittedCandidate(snapshot history.Snapshot, c Config, candidateEventID string, revision uint64, bodySHA string) (history.Event, error) {
	validator, err := PrepareCandidateValidator(context.Background(), snapshot, c)
	if err != nil {
		return history.Event{}, err
	}
	return validator.Validate(candidateEventID, revision, bodySHA)
}

func candidateIntent(event history.Event) (string, error) {
	var data map[string]json.RawMessage
	var sha string
	if strictjson.Decode(event.Body.Data, &data) != nil || json.Unmarshal(data[IntentField], &sha) != nil || !digestPattern.MatchString(sha) {
		return "", ErrConflict
	}
	return sha, nil
}

func validateCandidateBinding(b binding, sha string, event history.Event) error {
	var data map[string]json.RawMessage
	if strictjson.Decode(event.Body.Data, &data) != nil {
		return ErrConflict
	}
	var intentSHA string
	_ = json.Unmarshal(data[IntentField], &intentSHA)
	delete(data, IntentField)
	base, err := canonicalMetadata(marshal(data))
	var revision uint64
	var bodySHA string
	var recovery bool
	_ = json.Unmarshal(data["revision"], &revision)
	_ = json.Unmarshal(data["state_sha256"], &bodySHA)
	_ = json.Unmarshal(data["recovery"], &recovery)
	if err != nil || intentSHA != sha || hash(base) != b.MetadataSHA || revision != b.Revision || bodySHA != b.ProposalSHA || recovery != b.Recovery || event.Body.Kind != b.CandidateKind || event.Body.RootFingerprint != b.Root || event.Body.OwnerID != b.Owner || event.Body.SessionID != b.Session || event.Body.EventID != b.EventID || event.Body.Sequence != b.Sequence || !event.Body.Timestamp.Equal(b.Timestamp) {
		return ErrConflict
	}
	return nil
}

func inspectFacts(snapshot history.Snapshot, root string, c Config) (facts, error) {
	return inspectFactsContext(context.Background(), snapshot, root, c)
}
func inspectFactsContext(ctx context.Context, snapshot history.Snapshot, root string, c Config) (facts, error) {
	f := facts{candidates: map[string]history.Event{}, terminals: map[string]terminal{}, events: map[string]history.Event{}}
	for _, event := range snapshot.Events {
		if err := ctx.Err(); err != nil {
			return f, err
		}
		if event.Body.Kind != c.CandidateKind {
			continue
		}
		sha, err := candidateIntent(event)
		if err != nil {
			// An older native candidate without this protocol is not adopted.
			return f, err
		}
		if _, exists := f.candidates[sha]; exists {
			return f, ErrConflict
		}
		f.candidates[sha] = event
	}
	for _, event := range snapshot.Events {
		if err := ctx.Err(); err != nil {
			return f, err
		}
		if event.Body.Kind != TerminalKind {
			continue
		}
		var t terminal
		if strictjson.DecodeFields(event.Body.Data, &t, "binding", "intent_sha256", "candidate_event_id", "candidate_event_sha256", "decision", "decision_sha256", "wire_sha256", "publication_durable") != nil {
			return f, ErrConflict
		}
		if t.Binding.Domain != c.Domain {
			continue
		}
		if validateBinding(t.Binding, root, c) != nil || t.IntentSHA != hash(marshal(t.Binding)) || (t.Decision != "committed" && t.Decision != "aborted") || t.Decision == "committed" && !t.Durable || !digestPattern.MatchString(t.DecisionSHA) || t.WireSHA != t.Binding.WireSHA || event.Body.RootFingerprint != root || event.Body.OwnerID != t.Binding.Owner || event.Body.SessionID != t.Binding.Session || event.Body.Sequence <= t.Binding.Sequence {
			return f, ErrConflict
		}
		candidate, exists := f.candidates[t.IntentSHA]
		if !exists || candidate.Body.EventID != t.CandidateID || candidate.SHA256 != t.CandidateSHA || validateCandidateBinding(t.Binding, t.IntentSHA, candidate) != nil {
			return f, ErrConflict
		}
		if t.Binding.CursorSequence > uint64(len(snapshot.Events)) {
			return f, ErrConflict
		}
		if t.Binding.CursorSequence > 0 {
			at := snapshot.Events[t.Binding.CursorSequence-1]
			if at.Body.Sequence != t.Binding.CursorSequence || at.Body.EventID != t.Binding.CursorEventID || at.SHA256 != t.Binding.CursorEventSHA {
				return f, ErrConflict
			}
		}
		if _, duplicate := f.terminals[t.IntentSHA]; duplicate {
			return f, ErrConflict
		}
		f.terminals[t.IntentSHA], f.events[t.IntentSHA] = t, event
		if t.Decision == "committed" && t.Binding.Revision > f.floor {
			f.floor = t.Binding.Revision
		}
	}
	committed := map[string]uint64{}
	committedSequence := map[string]uint64{}
	committedRevisions := map[uint64]string{}
	type commitPoint struct{ sequence, revision uint64 }
	points := []commitPoint{}
	for sha, t := range f.terminals {
		if t.Decision == "committed" {
			if _, exists := committed[t.WireSHA]; exists {
				return f, ErrConflict
			}
			if _, exists := committedRevisions[t.Binding.Revision]; exists {
				return f, ErrConflict
			}
			committed[t.WireSHA] = t.Binding.Revision
			committedSequence[t.WireSHA] = f.events[sha].Body.Sequence
			committedRevisions[t.Binding.Revision] = t.WireSHA
			points = append(points, commitPoint{f.events[sha].Body.Sequence, t.Binding.Revision})
		}
	}
	sort.Slice(points, func(i, j int) bool { return points[i].sequence < points[j].sequence })
	for index, point := range points {
		if point.revision != uint64(index)+1 {
			return f, ErrConflict
		}
	}
	for _, t := range f.terminals {
		if t.Binding.PriorRevision > 0 && (committed[t.Binding.AuthoritySHA] != t.Binding.PriorRevision || committedSequence[t.Binding.AuthoritySHA] > t.Binding.CursorSequence) {
			return f, ErrConflict
		}
		var priorFloor uint64
		index := sort.Search(len(points), func(index int) bool { return points[index].sequence > t.Binding.CursorSequence })
		if index > 0 {
			priorFloor = points[index-1].revision
		}
		if priorFloor != t.Binding.PriorRevision {
			return f, ErrConflict
		}
	}
	return f, nil
}

// LoadLocked is private-domain loading: the caller already owns the domain
// lock. If it also owns history, pass that retained snapshot to avoid reentry.
// This function never repairs, creates metadata or acquires a domain lock.
func LoadLocked(ctx context.Context, store *safeio.Store, c Config, retained *history.Snapshot) (Loaded, error) {
	var loaded Loaded
	if err := c.validate(); err != nil {
		return loaded, err
	}
	_, _, present, err := readIntent(ctx, store, c)
	if err != nil {
		return loaded, err
	}
	if present {
		return loaded, ErrPending
	}
	if retained == nil {
		snapshot, readErr := history.ReadRetainedAuthority(ctx, store)
		if readErr != nil {
			return loaded, readErr
		}
		loaded.Journal = snapshot
	} else {
		loaded.Journal = *retained
	}
	f, err := inspectFactsContext(ctx, loaded.Journal, store.Fingerprint(), c)
	if err != nil {
		return loaded, err
	}
	for sha := range f.candidates {
		if _, resolved := f.terminals[sha]; !resolved {
			return loaded, ErrConflict
		}
	}
	return currentFromFacts(store, c, loaded, f)
}

func currentFromFacts(store *safeio.Store, c Config, loaded Loaded, f facts) (Loaded, error) {
	raw, err := store.ReadFile(c.Target, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if f.floor > 0 {
			return loaded, ErrConflict
		}
		return loaded, nil
	}
	if err != nil {
		return loaded, err
	}
	var value wire
	if strictjson.DecodeFields(raw, &value, "format", "body", "sha256", "event_id") != nil || value.Format != c.Format || value.SHA256 != hash(value.Body) || !bytes.Equal(marshal(value), raw) {
		return loaded, ErrConflict
	}
	revision, err := revisionOf(value.Body)
	if err != nil || revision < f.floor {
		return loaded, ErrConflict
	}
	var matched history.Event
	count := 0
	for sha, candidate := range f.candidates {
		if candidate.Body.EventID != value.EventID {
			continue
		}
		t := f.terminals[sha]
		if t.Decision != "committed" || t.Binding.Revision != revision || t.Binding.ProposalSHA != value.SHA256 || t.WireSHA != hash(raw) {
			return loaded, ErrConflict
		}
		matched = candidate
		count++
	}
	if count != 1 {
		return loaded, ErrConflict
	}
	loaded.Present, loaded.Raw, loaded.Body, loaded.Revision, loaded.Candidate = true, raw, value.Body, revision, matched
	return loaded, nil
}

package statepublication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func revisionOf(body []byte) (uint64, error) {
	var fields map[string]json.RawMessage
	if strictjson.Decode(body, &fields) != nil || fields == nil {
		return 0, ErrConflict
	}
	var revision uint64
	if json.Unmarshal(fields["revision"], &revision) != nil || revision == 0 || revision > 1_000_000 {
		return 0, ErrConflict
	}
	return revision, nil
}

func canonicalMetadata(raw []byte) ([]byte, error) {
	return history.CanonicalMetadata(raw)
}

func candidateData(i intent) ([]byte, error) {
	var fields map[string]json.RawMessage
	if strictjson.Decode(i.Metadata, &fields) != nil || fields == nil {
		return nil, ErrConflict
	}
	if _, exists := fields[IntentField]; exists {
		return nil, ErrConflict
	}
	fields[IntentField] = marshal(i.sha())
	return canonicalMetadata(marshal(fields))
}

func proposedWire(i intent) []byte {
	return marshal(wire{i.Binding.WireFormat, i.Body, i.Binding.ProposalSHA, i.Binding.EventID})
}

func cursor(snapshot history.Snapshot) (uint64, string, string, error) {
	if len(snapshot.Events) == 0 {
		if snapshot.LastSequence != 0 {
			return 0, "", "", ErrConflict
		}
		return 0, "", "", nil
	}
	last := snapshot.Events[len(snapshot.Events)-1]
	if last.Body.Sequence != snapshot.LastSequence {
		return 0, "", "", ErrConflict
	}
	return last.Body.Sequence, last.Body.EventID, last.SHA256, nil
}

func validateBinding(b binding, root string, c Config) error {
	if c.validate() != nil || b.Format != Format || !intentIDPattern.MatchString(b.ID) || b.Root != root || b.Domain != c.Domain || b.Target != c.Target || b.WireFormat != c.Format || b.CandidateKind != c.CandidateKind || b.Owner == "" || b.EventID == "" || b.Timestamp.IsZero() || b.Revision == 0 || b.Revision > 1_000_000 || b.Revision != b.PriorRevision+1 || !digestPattern.MatchString(b.ProposalSHA) || !digestPattern.MatchString(b.WireSHA) || !digestPattern.MatchString(b.MetadataSHA) || b.Sequence != b.CursorSequence+1 {
		return ErrConflict
	}
	if b.PriorPresent && !digestPattern.MatchString(b.PriorSHA) || !b.PriorPresent && b.PriorSHA != "" {
		return ErrConflict
	}
	if b.Recovery {
		if c.Domain != "impact" || b.PriorRevision == 0 || !digestPattern.MatchString(b.AuthoritySHA) || b.PriorPresent && b.BackupPath != backupPath(c, b.PriorSHA) || !b.PriorPresent && b.BackupPath != "" {
			return ErrConflict
		}
	} else if b.PriorPresent != (b.PriorRevision > 0) || b.AuthoritySHA != b.PriorSHA || b.BackupPath != "" {
		return ErrConflict
	}
	if b.CursorSequence == 0 && (b.CursorEventID != "" || b.CursorEventSHA != "") || b.CursorSequence > 0 && (b.CursorEventID == "" || !digestPattern.MatchString(b.CursorEventSHA)) {
		return ErrConflict
	}
	return nil
}

func validateIntent(i intent, root string, c Config) error {
	if err := validateBinding(i.Binding, root, c); err != nil {
		return err
	}
	revision, err := revisionOf(i.Body)
	metadata, metaErr := canonicalMetadata(i.Metadata)
	if err != nil || metaErr != nil || revision != i.Binding.Revision || hash(i.Body) != i.Binding.ProposalSHA || hash(i.Metadata) != i.Binding.MetadataSHA || !bytes.Equal(metadata, i.Metadata) || hash(proposedWire(i)) != i.Binding.WireSHA {
		return ErrConflict
	}
	return nil
}

func privateRecord(ctx context.Context, store *safeio.Store, target string, limit int64) ([]byte, error) {
	raw, version, err := store.SelectInput(ctx, target, limit, safeio.InputPrivateState)
	if err != nil {
		return nil, err
	}
	defer version.Close()
	if err := version.Check(ctx, store, target); err != nil {
		return nil, err
	}
	return raw, nil
}

func readIntent(ctx context.Context, store *safeio.Store, c Config) (intent, []byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return intent{}, nil, false, err
	}
	entries, err := store.ReadDir(intentParent(c))
	if errors.Is(err, fs.ErrNotExist) {
		return intent{}, nil, false, nil
	}
	if err != nil {
		return intent{}, nil, false, err
	}
	if len(entries) > 32 {
		return intent{}, nil, false, ErrConflict
	}
	for _, entry := range entries {
		if entry.Name() != "intent.json" && entry.Name() != "intent.json.candidate" {
			if strings.HasPrefix(entry.Name(), ".tenetora-remove-") {
				return intent{}, nil, true, ErrPending
			}
			return intent{}, nil, true, ErrConflict
		}
	}
	raw, err := privateRecord(ctx, store, c.IntentPath, maxIntentBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if len(entries) != 0 {
			return intent{}, nil, true, ErrConflict
		}
		return intent{}, nil, false, nil
	}
	if err != nil {
		return intent{}, nil, true, err
	}
	var i intent
	if strictjson.DecodeBounded(raw, &i, maxIntentBytes) != nil || !bytes.Equal(marshal(i), raw) || validateIntent(i, store.Fingerprint(), c) != nil {
		return intent{}, raw, true, ErrConflict
	}
	return i, raw, true, nil
}

func findCandidate(i intent, snapshot history.Snapshot) (history.Event, bool, error) {
	data, err := candidateData(i)
	if err != nil {
		return history.Event{}, false, err
	}
	if i.Binding.CursorSequence > uint64(len(snapshot.Events)) {
		return history.Event{}, false, ErrConflict
	}
	if i.Binding.CursorSequence > 0 {
		prior := snapshot.Events[i.Binding.CursorSequence-1]
		if prior.Body.Sequence != i.Binding.CursorSequence || prior.Body.EventID != i.Binding.CursorEventID || prior.SHA256 != i.Binding.CursorEventSHA {
			return history.Event{}, false, ErrConflict
		}
	}
	var found history.Event
	count := 0
	for _, event := range snapshot.Events {
		if event.Body.Sequence <= i.Binding.CursorSequence {
			continue
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(event.Body.Data, &fields) != nil {
			return history.Event{}, false, ErrConflict
		}
		var bound string
		_ = json.Unmarshal(fields[IntentField], &bound)
		if event.Body.EventID != i.Binding.EventID && bound != i.sha() {
			continue
		}
		if event.Body.Kind != i.Binding.CandidateKind || event.Body.RootFingerprint != i.Binding.Root || event.Body.OwnerID != i.Binding.Owner || event.Body.SessionID != i.Binding.Session || event.Body.Sequence != i.Binding.Sequence || !event.Body.Timestamp.Equal(i.Binding.Timestamp) || !bytes.Equal(event.Body.Data, data) {
			return history.Event{}, false, ErrConflict
		}
		found = event
		count++
	}
	if count > 1 {
		return history.Event{}, false, ErrConflict
	}
	return found, count == 1, nil
}

func bindCandidate(ctx context.Context, store *safeio.Store, c Config, i intent, event history.Event) error {
	bound := candidateBinding{i.sha(), event.Body.EventID, event.SHA256, event.Body.Sequence}
	raw := marshal(bound)
	prior, err := privateRecord(ctx, store, candidatePath(c), 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return store.PublishNewContext(ctx, candidatePath(c), raw)
	}
	if err != nil || !bytes.Equal(prior, raw) {
		return ErrConflict
	}
	return nil
}

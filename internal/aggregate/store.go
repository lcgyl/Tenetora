package aggregate

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func load(store *safeio.Store) (State, bool, error) {
	raw, err := store.ReadFile(StatePath, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, true, err
	}
	var wire struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA    string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &wire, "format", "body", "sha256"); err != nil {
		return State{}, true, err
	}
	if wire.Format != Format || wire.SHA != hash(wire.Body) {
		return State{}, true, errors.New("aggregate state format or bytes changed")
	}
	var value State
	if err := strictjson.DecodeFields(wire.Body, &value, "format", "revision", "aggregate_reference", "snapshot"); err != nil {
		return value, true, err
	}
	var bodyFields map[string]json.RawMessage
	if err := strictjson.Decode(wire.Body, &bodyFields); err != nil {
		return value, true, err
	}
	var snapshot Snapshot
	if err := strictjson.DecodeFields(bodyFields["snapshot"], &snapshot, "project_sha256", "parent_source", "gitlinks", "children", "parent_head"); err != nil {
		return value, true, err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(bodyFields["snapshot"], &fields); err != nil {
		return value, true, err
	}
	if _, err := source.DecodeContent(fields["parent_source"]); err != nil {
		return value, true, err
	}
	var links, children []json.RawMessage
	if err := strictjson.Decode(fields["gitlinks"], &links); err != nil {
		return value, true, err
	}
	for _, raw := range links {
		var link Link
		if err := strictjson.DecodeFields(raw, &link, "path", "pointer", "child_head", "child_root_sha256"); err != nil {
			return value, true, err
		}
	}
	if err := strictjson.Decode(fields["children"], &children); err != nil {
		return value, true, err
	}
	for _, raw := range children {
		var child Child
		if err := strictjson.DecodeFields(raw, &child, "path", "evidence"); err != nil {
			return value, true, err
		}
		var childFields map[string]json.RawMessage
		if err := strictjson.Decode(raw, &childFields); err != nil {
			return value, true, err
		}
		var evidence claim.RepositoryEvidence
		if err := strictjson.DecodeFields(childFields["evidence"], &evidence, "command_sha256", "claim_record_id", "claim_kind", "execution_assurance", "project_sha256", "verification_scope", "source_fingerprint", "claim_evidence_sha256"); err != nil {
			return value, true, err
		}
	}
	return value, true, value.validate(store.Fingerprint())
}
func result(state State, code string) Result {
	value := fresh()
	value.Status, value.Code, value.BindingID, value.Revision = "pass", code, state.BindingID, state.Revision
	value.Links, value.Children, value.ParentHead = state.Snapshot.Links, state.Snapshot.Children, state.Snapshot.ParentHead
	return value
}
func Create(ctx context.Context, root string, proofs map[string]string) (Result, error) {
	return create(ctx, root, proofs, nil)
}
func create(ctx context.Context, root string, proofs map[string]string, beforeFinal func() error) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	value := fresh()
	if len(proofs) == 0 || len(proofs) > 128 {
		return value, errors.New("aggregate creation requires a bounded nonempty child proof set")
	}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	if kind, err := store.EntryKind(".tenetora"); err != nil || !kind.IsDir() {
		return value, errors.New("aggregate governance root is missing or unsafe")
	}
	if _, exists, err := load(store); err != nil {
		return value, err
	} else if exists {
		return value, errors.New("aggregate state already exists; check the original binding")
	}
	snapshot, err := collect(ctx, root, proofs, nil, beforeFinal)
	if err != nil {
		return value, err
	}
	state := State{Format: Format, Revision: 1, Snapshot: snapshot}
	state.BindingID = binding(snapshot)
	raw, err := encode(state)
	if err != nil {
		return value, err
	}
	if err := stateformat.Ensure(store); err != nil {
		return value, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return value, err
	}
	defer release()
	if _, exists, err := load(store); err != nil {
		return value, err
	} else if exists {
		return value, errors.New("aggregate state changed concurrently")
	}
	// The lock may have blocked; collect the exact same facts once more before
	// exclusive publication. No failed operation replaces an existing binding.
	final, err := collect(ctx, root, proofs, snapshot.Parent.KnownPaths(), nil)
	if err != nil || binding(final) != state.BindingID {
		return value, errors.New("aggregate subject changed before publication")
	}
	if err := store.PublishNew(StatePath, raw); err != nil {
		return value, err
	}
	return result(state, "aggregate-claim-created"), ctx.Err()
}
func Check(ctx context.Context, root string) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	value := fresh()
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	state, exists, err := load(store)
	if err != nil {
		return value, err
	}
	if !exists {
		return value, errors.New("aggregate state is missing")
	}
	proofs := map[string]string{}
	for _, child := range state.Snapshot.Children {
		proofs[child.Path] = child.Evidence.RecordID
	}
	current, err := collect(ctx, root, proofs, state.Snapshot.Parent.KnownPaths(), nil)
	if err != nil {
		return value, err
	}
	if binding(current) != state.BindingID {
		return value, errors.New("aggregate parent, gitlinks or child evidence changed")
	}
	last, exists, err := load(store)
	if err != nil || !exists || last.BindingID != state.BindingID || hash(marshal(last)) != hash(marshal(state)) {
		return value, errors.New("aggregate state changed during query")
	}
	state.Snapshot.ParentHead = current.ParentHead
	return result(state, "aggregate-claim-valid"), ctx.Err()
}

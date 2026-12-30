// Package completion defines the immutable goal completion commit shared by
// claim writers and alignment lifecycle readers. It never executes checks or
// grants permission for Git operations, deployment, or a different goal.
package completion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const Format = "tenetora-go-completion-v1"
const ClaimFormat = "tenetora-go-claim-v1"
const Directory = stateformat.Directory + "/completion-commits"

var proofPattern = lazypattern.New(`^gclaim-[0-9a-f]{32}$`)
var eventPattern = lazypattern.New(`^evtg-[0-9a-f]{32}$`)
var runPattern = lazypattern.New(`^vrg-[0-9a-f]{32}$`)
var idPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)
var identityPattern = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$`)
var toolPattern = lazypattern.New(`^[a-z][a-z0-9-]{1,31}$`)
var digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)

type Binding struct {
	RootFingerprint string `json:"root_fingerprint"`
	ID              string `json:"alignment_id"`
	OwnerID         string `json:"owner_id"`
	ConversationID  string `json:"conversation_id"`
	ContinuityID    string `json:"conversation_continuity_id"`
	Tool            string `json:"tool"`
	GoalFingerprint string `json:"goal_fingerprint"`
	HandoffSHA256   string `json:"handoff_sha256"`
}

type Receipt struct {
	Proof             string    `json:"proof"`
	CandidateEventID  string    `json:"candidate_event_id"`
	CandidateSequence uint64    `json:"candidate_sequence"`
	CandidateSHA256   string    `json:"candidate_sha256"`
	Binding           Binding   `json:"binding"`
	CommittedAt       time.Time `json:"committed_at"`
}

func hash(raw []byte) string { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }

func (value Binding) Validate() error {
	if !digestPattern.MatchString(value.RootFingerprint) || !textpolicy.Opaque(value.ID, idPattern.Compiled()) || !textpolicy.Opaque(value.OwnerID, identityPattern.Compiled()) || !textpolicy.Opaque(value.ConversationID, identityPattern.Compiled()) || !textpolicy.Opaque(value.Tool, toolPattern.Compiled()) || value.Tool == "unknown" || !digestPattern.MatchString(value.GoalFingerprint) || !digestPattern.MatchString(value.HandoffSHA256) {
		return errors.New("invalid completion goal binding")
	}
	if value.ContinuityID != "" && !textpolicy.Opaque(value.ContinuityID, identityPattern.Compiled()) {
		return errors.New("invalid completion continuity")
	}
	return nil
}

func (value Receipt) Validate() error {
	if !proofPattern.MatchString(value.Proof) || !eventPattern.MatchString(value.CandidateEventID) || value.CandidateSequence == 0 || value.CandidateSequence > history.MaxRetainedEvents || !digestPattern.MatchString(value.CandidateSHA256) || value.CommittedAt.IsZero() {
		return errors.New("invalid completion candidate receipt")
	}
	return value.Binding.Validate()
}

func Path(id string) (string, error) {
	if !textpolicy.Opaque(id, idPattern.Compiled()) {
		return "", errors.New("explicit completion task ID is required")
	}
	return Directory + "/" + hash([]byte(id)) + ".json", nil
}

func Encode(value Receipt) ([]byte, error) {
	if err := value.Validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}{Format, body, hash(body)})
}

func Read(store *safeio.Store, id string) (Receipt, bool, error) {
	path, err := Path(id)
	if err != nil {
		return Receipt{}, false, err
	}
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return Receipt{}, false, nil
	}
	if err != nil {
		return Receipt{}, false, err
	}
	var wire struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &wire, "format", "body", "sha256"); err != nil {
		return Receipt{}, false, err
	}
	if wire.Format != Format || wire.SHA256 != hash(wire.Body) {
		return Receipt{}, false, errors.New("completion receipt format or bytes changed")
	}
	var value Receipt
	if err := strictjson.DecodeFields(wire.Body, &value, "proof", "candidate_event_id", "candidate_sequence", "candidate_sha256", "binding", "committed_at"); err != nil {
		return value, false, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(wire.Body, &fields)
	if err := strictjson.DecodeFields(fields["binding"], &value.Binding, "root_fingerprint", "alignment_id", "owner_id", "conversation_id", "conversation_continuity_id", "tool", "goal_fingerprint", "handoff_sha256"); err != nil {
		return value, false, err
	}
	if err := value.Validate(); err != nil {
		return value, false, err
	}
	if value.Binding.ID != id || value.Binding.RootFingerprint != store.Fingerprint() {
		return value, false, errors.New("completion belongs to another root or goal")
	}
	return value, true, nil
}

func SameCandidate(left, right Receipt) bool {
	left.CommittedAt = right.CommittedAt
	return left == right
}

// Publish never replaces a previous goal commit, including an unknown file.
// On error the caller must read back and distinguish visible commit from no
// commit; an error after publication is not permission to mint another proof.
func Publish(store *safeio.Store, value Receipt) error {
	if value.Binding.RootFingerprint != store.Fingerprint() {
		return errors.New("completion root mismatch")
	}
	raw, err := Encode(value)
	if err != nil {
		return err
	}
	path, _ := Path(value.Binding.ID)
	return store.PublishNew(path, raw)
}

// ValidateCandidate consumes a caller-owned retained snapshot. It acquires no
// locks, so the completion writer may use it while holding the history lock.
func ValidateCandidate(ctx context.Context, store *safeio.Store, value Receipt, journal history.Snapshot) error {
	if err := value.Validate(); err != nil {
		return err
	}
	if value.Binding.RootFingerprint != store.Fingerprint() {
		return errors.New("completion root mismatch")
	}
	path := stateformat.Directory + "/claims/" + value.Proof + "/claim.json"
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	var wire struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &wire, "format", "body", "sha256"); err != nil {
		return err
	}
	if wire.Format != ClaimFormat || wire.SHA256 != hash(wire.Body) || wire.SHA256 != value.CandidateSHA256 {
		return errors.New("completion candidate bytes changed")
	}
	created, err := ValidateCandidateWire(wire.Body)
	if err != nil {
		return err
	}
	if value.CommittedAt.Before(created) {
		return errors.New("completion commit predates candidate preparation")
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(wire.Body, &fields); err != nil {
		return err
	}
	get := func(key string) string { var out string; json.Unmarshal(fields[key], &out); return out }
	var scopes []string
	json.Unmarshal(fields["verification_scope"], &scopes)
	var sourcePresent bool
	json.Unmarshal(fields["source_present"], &sourcePresent)
	if get("record_id") != value.Proof || get("root_fingerprint") != store.Fingerprint() || get("claim_kind") != "completion" || get("verification_status") != "passed" || scopes == nil || len(scopes) != 0 || !sourcePresent {
		return errors.New("completion cannot use partial, failed or scoped evidence")
	}
	var actor struct {
		Owner        string `json:"owner_id"`
		Conversation string `json:"conversation_id"`
		Continuity   string `json:"conversation_continuity_id"`
		Host         string `json:"host_session_id"`
		Tool         string `json:"tool"`
	}
	if err := strictjson.DecodeFields(fields["identity"], &actor, "owner_id", "conversation_id", "conversation_continuity_id", "host_session_id", "tool"); err != nil {
		return err
	}
	var task struct {
		ID            string `json:"alignment_id"`
		Goal          string `json:"goal_fingerprint"`
		Handoff       string `json:"handoff_sha256"`
		Status        string `json:"alignment_status"`
		Lifecycle     string `json:"lifecycle_status"`
		Attempt       string `json:"execution_attempt_id"`
		AttemptStatus string `json:"execution_attempt_status"`
	}
	if err := strictjson.DecodeFields(fields["task_binding"], &task, "alignment_id", "goal_fingerprint", "handoff_sha256", "alignment_status", "lifecycle_status", "execution_attempt_id", "execution_attempt_status"); err != nil {
		return err
	}
	if actor.Owner != value.Binding.OwnerID || actor.Conversation != value.Binding.ConversationID || actor.Continuity != value.Binding.ContinuityID || actor.Tool != value.Binding.Tool || !textpolicy.Opaque(actor.Host, identityPattern.Compiled()) || task.ID != value.Binding.ID || task.Goal != value.Binding.GoalFingerprint || task.Handoff != value.Binding.HandoffSHA256 || (task.Status != "confirmed" && task.Status != "accepted-with-risks") || task.Lifecycle != "open" || task.Attempt != "" && task.AttemptStatus != "completed" {
		return errors.New("completion candidate identity or audited task binding differs")
	}
	sourceRaw, err := store.ReadFile(stateformat.Directory+"/claims/"+value.Proof+"/source.json", strictjson.MaxBytes)
	if err != nil {
		return err
	}
	if hash(sourceRaw) != get("source_snapshot_sha256") {
		return errors.New("completion candidate source bytes changed")
	}
	captured, err := source.DecodeContent(sourceRaw)
	if err != nil {
		return err
	}
	if captured.ProjectSHA256 != store.Fingerprint() || captured.Fingerprint != get("source_fingerprint") || len(captured.Scope) != 0 {
		return errors.New("completion source does not bind full project content")
	}
	matched := false
	for _, event := range journal.Events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if event.Body.EventID != value.CandidateEventID {
			continue
		}
		var meta struct {
			ID     string `json:"claim_id"`
			SHA256 string `json:"claim_sha256"`
		}
		if err := strictjson.DecodeFields(event.Body.Data, &meta, "claim_id", "claim_sha256"); err != nil {
			return err
		}
		if matched || event.Body.Kind != "verification-claim" || event.Body.Sequence != value.CandidateSequence || event.Body.OwnerID != actor.Owner || event.Body.SessionID != actor.Host || meta.ID != value.Proof || meta.SHA256 != value.CandidateSHA256 {
			return errors.New("completion receipt does not cover the exact raw candidate event")
		}
		if value.CommittedAt.Before(event.Body.Timestamp) {
			return errors.New("completion commit predates its raw candidate event")
		}
		matched = true
	}
	if !matched {
		return errors.New("completion raw candidate is absent from retained history")
	}
	return nil
}

func ReadAuthority(ctx context.Context, store *safeio.Store, id string) (Receipt, bool, error) {
	value, exists, err := Read(store, id)
	if err != nil || !exists {
		return value, exists, err
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil && !errors.Is(err, history.ErrView) {
		return Receipt{}, false, err
	}
	if err := ValidateCandidate(ctx, store, value, journal); err != nil {
		return Receipt{}, false, err
	}
	return value, true, nil
}

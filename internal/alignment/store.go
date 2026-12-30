package alignment

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Directory = ".tenetora/state/go-v1/alignment"
const lockPath = Directory + "/.alignment.lock"

func path(id string) (string, error) {
	if !safeOpaque(id, idPattern.Compiled()) {
		return "", errors.New("explicit task alignment ID is required")
	}
	return Directory + "/sessions/" + id + ".json", nil
}

func encode(value Session) ([]byte, error) {
	if err := validate(value); err != nil {
		return nil, err
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	raw, err := json.Marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}{Format, body, hex.EncodeToString(sum[:])})
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, errors.New("alignment session exceeds supported byte bound")
	}
	return raw, nil
}

func decode(raw []byte, root, id string) (Session, error) {
	var envelope struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &envelope, "format", "body", "sha256"); err != nil {
		return Session{}, err
	}
	sum := sha256.Sum256(envelope.Body)
	if envelope.Format != Format || envelope.SHA256 != hex.EncodeToString(sum[:]) {
		return Session{}, errors.New("alignment format or raw bytes are invalid; legacy Python sessions are not trusted")
	}
	return decodeSessionBody(envelope.Body, root, id)
}

func decodeSessionBody(raw []byte, root, id string) (Session, error) {
	var value Session
	if err := strictjson.DecodeFields(raw, &value, "session_id", "root_fingerprint", "identity", "goal", "goal_fingerprint", "risk_level", "status", "fields", "revision", "created_at", "updated_at", "expires_at", "batch_question_count", "total_question_count", "checkpoint_count", "blocked_reason", "confirmation_request", "execution_attempts", "transitions", "base_current_revision", "handoff_sha256", "lifecycle"); err != nil {
		return Session{}, err
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	if err := strictjson.DecodeFields(fields["identity"], &value.Identity, "owner_id", "conversation_id", "conversation_continuity_id", "host_session_id", "tool"); err != nil {
		return Session{}, err
	}
	if err := strictjson.DecodeFields(fields["confirmation_request"], &value.ConfirmationRequest, "revision", "goal_fingerprint", "summary_sha256", "requested_at", "expires_at"); err != nil {
		return Session{}, err
	}
	if err := strictjson.DecodeFields(fields["lifecycle"], &value.Lifecycle, "status", "last_activity_at", "closed_at", "completion_proof"); err != nil {
		return Session{}, err
	}
	var attempts []json.RawMessage
	json.Unmarshal(fields["execution_attempts"], &attempts)
	for i, raw := range attempts {
		if err := strictjson.DecodeFields(raw, &value.ExecutionAttempts[i], "execution_attempt_id", "owner_id", "conversation_continuity_id", "tool", "provider", "model", "status", "base_revision", "created_at", "ended_at", "reason"); err != nil {
			return Session{}, err
		}
	}
	var transitions []json.RawMessage
	json.Unmarshal(fields["transitions"], &transitions)
	for i, raw := range transitions {
		if err := strictjson.DecodeFields(raw, &value.Transitions[i], "at", "from", "to"); err != nil {
			return Session{}, err
		}
	}
	if value.RootFingerprint != root || value.ID != id {
		return Session{}, errors.New("alignment belongs to another root or task")
	}
	return value, validate(value)
}

func requireProject(store *safeio.Store) error {
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return errors.New("project governance is missing or unsafe")
	}
	return nil
}

func Start(ctx context.Context, store *safeio.Store, id, goal, risk string, identity Identity, fields map[string][]string, now time.Time) (Session, error) {
	return start(ctx, store, id, goal, risk, identity, fields, now, nil)
}

func start(ctx context.Context, store *safeio.Store, id, goal, risk string, identity Identity, fields map[string][]string, now time.Time, beforePublish func() error) (Session, error) {
	if err := requireProject(store); err != nil {
		return Session{}, err
	}
	if id == "" {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return Session{}, err
		}
		id = "aligng-" + hex.EncodeToString(nonce[:])
	}
	value, err := newSession(id, store.Fingerprint(), goal, risk, identity, fields, now)
	if err != nil {
		return Session{}, err
	}
	target, err := path(id)
	if err != nil {
		return Session{}, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return Session{}, err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return Session{}, err
	}
	if _, exists, err := completion.Read(store, id); err != nil {
		return Session{}, err
	} else if exists {
		return Session{}, errors.New("a completed task ID cannot be reused")
	}
	current, err := readCurrentContext(ctx, store)
	if err != nil {
		return Session{}, err
	}
	value.BaseCurrentRevision = current.Revision
	raw, err := encode(value)
	if err != nil {
		return Session{}, err
	}
	if err := stateformat.Ensure(store); err != nil {
		return Session{}, err
	}
	if _, err := store.EntryKind(target); err == nil {
		return Session{}, errors.New("task alignment ID already exists; use a new ID")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Session{}, err
	}
	entries, err := store.ReadDir(Directory + "/sessions")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Session{}, err
	}
	if len(entries) >= 192 {
		return Session{}, errors.New("alignment storage bound reached; archive or abandon pending tasks before starting more")
	}
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return Session{}, err
		}
	}
	if err := writeLoaded(ctx, store, target, nil, raw); err != nil {
		if publicationCommitted(err) {
			return value, err
		}
		return Session{}, err
	}
	return value, nil
}

func read(store *safeio.Store, id string) (Session, error) {
	return readContext(context.Background(), store, id)
}

func readContext(ctx context.Context, store *safeio.Store, id string) (Session, error) {
	value, _, err := readContextVersion(ctx, store, id)
	return value, err
}

func readContextVersion(ctx context.Context, store *safeio.Store, id string) (Session, []byte, error) {
	target, err := path(id)
	if err != nil {
		return Session{}, nil, err
	}
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if err != nil {
		return Session{}, nil, err
	}
	value, err := decode(raw, store.Fingerprint(), id)
	if err != nil {
		return Session{}, raw, err
	}
	value, err = projectCompletion(ctx, store, value)
	return value, raw, err
}

// readContextSnapshot reuses the production completion projection with a
// caller-owned retained journal. The caller already owns alignment/history.
func readContextSnapshot(ctx context.Context, store *safeio.Store, id string, journal history.Snapshot) (Session, error) {
	target, err := path(id)
	if err != nil {
		return Session{}, err
	}
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if err != nil {
		return Session{}, err
	}
	value, err := decode(raw, store.Fingerprint(), id)
	if err != nil {
		return Session{}, err
	}
	return projectCompletionSnapshot(ctx, store, value, journal)
}

func Load(ctx context.Context, store *safeio.Store, id string) (Session, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	// An atomic single session read needs no writer lock or directory creation.
	value, err := readContext(ctx, store, id)
	if err == nil && confirmed(value.Status) {
		_, err = readHandoff(store, value)
	}
	return value, err
}

func Update(ctx context.Context, store *safeio.Store, id string, actor Identity, expectedRevision uint64, mutation Mutation, now time.Time) (Session, error) {
	return update(ctx, store, id, actor, expectedRevision, mutation, now, nil)
}

func update(ctx context.Context, store *safeio.Store, id string, actor Identity, expectedRevision uint64, mutation Mutation, now time.Time, beforePublish func() error) (Session, error) {
	if err := requireProject(store); err != nil {
		return Session{}, err
	}
	// Check the locator before a lock can create anything for invalid input.
	if _, err := path(id); err != nil {
		return Session{}, err
	}
	if _, err := store.EntryKind(Directory); err != nil {
		return Session{}, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return Session{}, err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return Session{}, err
	}
	current, loaded, err := readContextVersion(ctx, store, id)
	if err != nil {
		return Session{}, err
	}
	if expectedRevision != 0 && expectedRevision != current.Revision {
		return Session{}, errors.New("alignment revision changed; reload the selected task")
	}
	value, err := Advance(current, actor, mutation, now)
	if err != nil {
		return Session{}, err
	}
	raw, err := encode(value)
	if err != nil {
		return Session{}, err
	}
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	target, _ := path(id)
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return Session{}, err
		}
	}
	if err := writeLoaded(ctx, store, target, loaded, raw); err != nil {
		if publicationCommitted(err) {
			return value, err
		}
		return Session{}, err
	}
	return value, nil
}

type Summary struct {
	ID                string    `json:"session_id"`
	OwnerID           string    `json:"owner_id"`
	Status            string    `json:"status"`
	ExpiredFromStatus string    `json:"expired_from_status"`
	Actionable        bool      `json:"actionable"`
	Revision          uint64    `json:"revision"`
	ExpiresAt         time.Time `json:"expires_at"`
	LifecycleStatus   string    `json:"lifecycle_status"`
	Goal              string    `json:"goal,omitempty"`
}

func Summarize(value Session, now time.Time) Summary {
	status, actionable := value.EffectiveStatus(now)
	result := Summary{ID: value.ID, OwnerID: value.Identity.OwnerID, Status: status, Actionable: actionable, Revision: value.Revision, ExpiresAt: value.ExpiresAt}
	result.LifecycleStatus = EffectiveLifecycle(value, now)
	if status == "expired" {
		result.ExpiredFromStatus = value.Status
	}
	return result
}

// A confirmed handoff remains historical after its lifecycle closes. It is
// neither a live interview nor an automatically selected current goal.
func UnscopedStatus(summaries []Summary) string {
	open := 0
	pending := false
	historical := false
	for _, item := range summaries {
		if active(item.Status) {
			return "conflict"
		}
		if item.LifecycleStatus == "open" {
			open++
		}
		pending = pending || item.Actionable
		historical = historical || confirmed(item.Status)
	}
	if open > 1 {
		return "conflict"
	}
	if pending {
		return "stale"
	}
	if historical {
		return "historical"
	}
	return "idle"
}

func List(ctx context.Context, store *safeio.Store, now time.Time) ([]Summary, error) {
	return listSummaries(ctx, store, now, "", "")
}

// ListOwned derives owner, revision and visible goal from each single parsed
// record under the domain lock; no prior summary can authorize a later read.
func ListOwned(ctx context.Context, store *safeio.Store, owner, conversation string, now time.Time) ([]Summary, error) {
	if !safeOpaque(owner, ownerPattern.Compiled()) || (conversation != "" && !safeOpaque(conversation, ownerPattern.Compiled())) {
		return nil, errors.New("valid list owner/conversation identity is required")
	}
	if _, err := store.EntryKind(Directory); errors.Is(err, fs.ErrNotExist) {
		return []Summary{}, nil
	} else if err != nil {
		return nil, err
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	defer release()
	return listSummaries(ctx, store, now, owner, conversation)
}

func listSummaries(ctx context.Context, store *safeio.Store, now time.Time, owner, conversation string) ([]Summary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := store.ReadDir(Directory + "/sessions")
	if errors.Is(err, fs.ErrNotExist) {
		return []Summary{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(entries) > 192 {
		return nil, errors.New("alignment storage bound exceeded")
	}
	result := []Summary{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tenetora-write-") && entry.Type().IsRegular() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".json") || !entry.Type().IsRegular() {
			return nil, errors.New("unsafe or unknown alignment entry")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		value, err := readContext(ctx, store, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		if confirmed(value.Status) {
			if _, err := readHandoff(store, value); err != nil {
				return nil, err
			}
		}
		summary := Summarize(value, now)
		if owner != "" && value.Identity.OwnerID == owner && (conversation == "" || value.Identity.ConversationID == conversation) {
			summary.Goal = value.Goal
		}
		result = append(result, summary)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

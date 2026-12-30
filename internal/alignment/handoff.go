package alignment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const HandoffFormat = "tenetora-go-alignment-handoff-v1"
const OpenGoalLease = 30 * 24 * time.Hour
const currentPath = Directory + "/current.json"

type Confirmation struct {
	Source          string    `json:"source"`
	Assurance       string    `json:"assurance"`
	ActorID         string    `json:"actor_id"`
	EventID         string    `json:"event_id"`
	Reason          string    `json:"reason"`
	AcceptedRisk    string    `json:"accepted_risk"`
	AuthorizedAt    time.Time `json:"authorized_at"`
	RequestRevision uint64    `json:"request_revision"`
	SummarySHA256   string    `json:"summary_sha256"`
}

type Handoff struct {
	Frozen       Session      `json:"frozen_session"`
	Status       string       `json:"status"`
	Confirmation Confirmation `json:"confirmation"`
}

type ConfirmationInput struct {
	Source, ActorID, EventID, Reason, AcceptedRisk string
}

type ConfirmResult struct {
	Handoff               Handoff  `json:"handoff"`
	SHA256                string   `json:"handoff_sha256"`
	OperationCommitted    bool     `json:"operation_committed"`
	CurrentPointerUpdated bool     `json:"current_pointer_updated"`
	Warnings              []string `json:"warnings"`
}

type currentPointer struct {
	Format          string `json:"format"`
	RootFingerprint string `json:"root_fingerprint"`
	Revision        uint64 `json:"revision"`
	ID              string `json:"session_id"`
	HandoffSHA256   string `json:"handoff_sha256"`
}

func validateHandoff(value Handoff) error {
	session, record := value.Frozen, value.Confirmation
	if err := validate(session); err != nil {
		return err
	}
	if session.Status != "awaiting-confirmation" || !confirmed(value.Status) {
		return errors.New("invalid handoff frozen status")
	}
	if record.Source != "user-message" || record.Assurance != "recorded-user-assertion" || !safeOpaque(record.ActorID, ownerPattern.Compiled()) || !safeOpaque(record.EventID, ownerPattern.Compiled()) {
		return errors.New("handoff confirmation lacks audited event metadata")
	}
	if record.ActorID != session.Identity.OwnerID && (session.Identity.ConversationID == "" || record.ActorID != session.Identity.ConversationID) && (session.Identity.ContinuityID == "" || record.ActorID != session.Identity.ContinuityID) {
		return errors.New("handoff confirmation actor mismatch")
	}
	request := session.ConfirmationRequest
	if record.RequestRevision != request.Revision || record.SummarySHA256 != request.SummarySHA256 || record.SummarySHA256 != summaryDigest(session) || record.AuthorizedAt.Before(request.RequestedAt) || !record.AuthorizedAt.Before(request.ExpiresAt) {
		return errors.New("handoff confirmation request is stale or inconsistent")
	}
	for _, text := range []string{record.Reason, record.AcceptedRisk} {
		if text != "" {
			if clean, err := safeText(text); err != nil || clean != text {
				return errors.New("unsafe confirmation metadata")
			}
		}
	}
	if (value.Status == "accepted-with-risks") != (record.AcceptedRisk != "") {
		return errors.New("handoff accepted risk does not match its status")
	}
	return nil
}

func encodeHandoff(value Handoff) ([]byte, string, error) {
	if err := validateHandoff(value); err != nil {
		return nil, "", err
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	raw, err := json.Marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}{HandoffFormat, body, digest})
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, "", errors.New("handoff exceeds supported bound")
	}
	return raw, digest, nil
}

func decodeHandoff(raw []byte, root, id, expected string) (Handoff, error) {
	var envelope struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &envelope, "format", "body", "sha256"); err != nil {
		return Handoff{}, err
	}
	sum := sha256.Sum256(envelope.Body)
	if envelope.Format != HandoffFormat || envelope.SHA256 != expected || expected != hex.EncodeToString(sum[:]) {
		return Handoff{}, errors.New("handoff raw bytes or format changed")
	}
	var fields struct {
		Frozen       json.RawMessage `json:"frozen_session"`
		Status       string          `json:"status"`
		Confirmation json.RawMessage `json:"confirmation"`
	}
	if err := strictjson.DecodeFields(envelope.Body, &fields, "frozen_session", "status", "confirmation"); err != nil {
		return Handoff{}, err
	}
	session, err := decodeSessionBody(fields.Frozen, root, id)
	if err != nil {
		return Handoff{}, err
	}
	value := Handoff{Frozen: session, Status: fields.Status}
	if err := strictjson.DecodeFields(fields.Confirmation, &value.Confirmation, "source", "assurance", "actor_id", "event_id", "reason", "accepted_risk", "authorized_at", "request_revision", "summary_sha256"); err != nil {
		return Handoff{}, err
	}
	return value, validateHandoff(value)
}

func handoffPath(digest string) (string, error) {
	if !digestPattern.MatchString(digest) {
		return "", errors.New("invalid Go handoff digest")
	}
	return Directory + "/handoffs/" + digest + ".json", nil
}

func readHandoff(store *safeio.Store, session Session) (Handoff, error) {
	if !confirmed(session.Status) {
		return Handoff{}, errors.New("task has no committed Go handoff; legacy evidence is not adopted")
	}
	path, err := handoffPath(session.HandoffSHA256)
	if err != nil {
		return Handoff{}, err
	}
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if err != nil {
		return Handoff{}, err
	}
	value, err := decodeHandoff(raw, store.Fingerprint(), session.ID, session.HandoffSHA256)
	if err != nil {
		return Handoff{}, err
	}
	if !bindingOf(value).matches(session) {
		return Handoff{}, errors.New("committed handoff differs from current task identity/summary")
	}
	return value, nil
}

type handoffBinding struct {
	taskID, status, summary string
	request                 Request
}

func bindingOf(value Handoff) handoffBinding {
	return handoffBinding{value.Frozen.ID, value.Status, summaryDigest(value.Frozen), value.Frozen.ConfirmationRequest}
}
func (binding handoffBinding) matches(session Session) bool {
	return binding.taskID == session.ID && binding.status == session.Status && binding.summary == summaryDigest(session) && binding.request == session.ConfirmationRequest
}

func readCurrent(store *safeio.Store) (currentPointer, error) {
	return readCurrentContext(context.Background(), store)
}

func readCurrentContext(ctx context.Context, store *safeio.Store) (currentPointer, error) {
	pointer, _, err := readCurrentVersion(ctx, store)
	return pointer, err
}

func readCurrentVersion(ctx context.Context, store *safeio.Store) (currentPointer, []byte, error) {
	raw, err := store.ReadFile(currentPath, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return currentPointer{}, nil, nil
	}
	if err != nil {
		return currentPointer{}, nil, err
	}
	var pointer currentPointer
	if err := strictjson.DecodeFields(raw, &pointer, "format", "root_fingerprint", "revision", "session_id", "handoff_sha256"); err != nil {
		return pointer, raw, err
	}
	if pointer.Format != "tenetora-go-current-alignment-v1" || pointer.RootFingerprint != store.Fingerprint() || pointer.Revision == 0 || pointer.Revision > 1_000_000 || !safeOpaque(pointer.ID, idPattern.Compiled()) || !digestPattern.MatchString(pointer.HandoffSHA256) {
		return pointer, raw, errors.New("current alignment pointer is invalid")
	}
	session, err := readContext(ctx, store, pointer.ID)
	if err != nil {
		return pointer, raw, err
	}
	if session.HandoffSHA256 != pointer.HandoffSHA256 {
		return pointer, raw, errors.New("current alignment pointer refers to another handoff")
	}
	_, err = readHandoff(store, session)
	return pointer, raw, err
}

func Confirm(ctx context.Context, store *safeio.Store, id string, actor Identity, expectedRevision uint64, input ConfirmationInput, now time.Time) (ConfirmResult, error) {
	return confirm(ctx, store, id, actor, expectedRevision, input, now, nil)
}

func confirm(ctx context.Context, store *safeio.Store, id string, actor Identity, expectedRevision uint64, input ConfirmationInput, now time.Time, afterSession func() error) (ConfirmResult, error) {
	return confirmPublication(ctx, store, id, actor, expectedRevision, input, now, nil, afterSession)
}

func confirmPublication(ctx context.Context, store *safeio.Store, id string, actor Identity, expectedRevision uint64, input ConfirmationInput, now time.Time, beforePublish func(string) error, afterSession func() error) (ConfirmResult, error) {
	if expectedRevision == 0 {
		return ConfirmResult{}, errors.New("confirmation requires the exact --expected-revision from the displayed request")
	}
	if _, err := path(id); err != nil {
		return ConfirmResult{}, err
	}
	if _, err := store.EntryKind(Directory); err != nil {
		return ConfirmResult{}, err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return ConfirmResult{}, err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return ConfirmResult{}, err
	}
	session, loaded, err := readContextVersion(ctx, store, id)
	if err != nil {
		return ConfirmResult{}, err
	}
	if session.Identity.OwnerID != actor.OwnerID || (actor.ConversationID != "" && session.Identity.ConversationID != actor.ConversationID) {
		return ConfirmResult{}, errors.New("alignment confirmation owner or conversation mismatch")
	}
	if session.Status != "awaiting-confirmation" || !now.Before(session.ExpiresAt) || now.Before(session.UpdatedAt) || session.Revision != expectedRevision {
		return ConfirmResult{}, errors.New("confirmation request expired, changed or already finalized")
	}
	value := Handoff{Frozen: session, Status: "confirmed", Confirmation: Confirmation{Source: input.Source, Assurance: "recorded-user-assertion", ActorID: input.ActorID, EventID: input.EventID, Reason: input.Reason, AcceptedRisk: input.AcceptedRisk, AuthorizedAt: now, RequestRevision: expectedRevision, SummarySHA256: summaryDigest(session)}}
	if input.AcceptedRisk != "" {
		value.Status = "accepted-with-risks"
	}
	raw, digest, err := encodeHandoff(value)
	if err != nil {
		return ConfirmResult{}, err
	}
	pointer, pointerInput, err := readCurrentVersion(ctx, store)
	if err != nil {
		return ConfirmResult{}, err
	}
	// Enforce the existing 64-open-goal bound before writing authority.
	entries, err := store.ReadDir(Directory + "/sessions")
	if err != nil {
		return ConfirmResult{}, err
	}
	open := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tenetora-write-") && entry.Type().IsRegular() {
			continue
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			return ConfirmResult{}, errors.New("unsafe or unknown alignment session entry")
		}
		other, err := readContext(ctx, store, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return ConfirmResult{}, err
		}
		if confirmed(other.Status) && EffectiveLifecycle(other, now) == "open" {
			if _, err := readHandoff(store, other); err != nil {
				return ConfirmResult{}, err
			}
			open++
		}
	}
	if open >= 64 {
		return ConfirmResult{}, errors.New("too many open alignment goals; archive or complete one first")
	}
	target, _ := handoffPath(digest)
	result := ConfirmResult{Handoff: value, SHA256: digest, Warnings: []string{}}
	if previous, err := store.ReadFile(target, strictjson.MaxBytes); err == nil {
		if !bytes.Equal(previous, raw) {
			return ConfirmResult{}, errors.New("handoff content-addressed target was modified")
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := ctx.Err(); err != nil {
			return ConfirmResult{}, err
		}
		if beforePublish != nil {
			if err := beforePublish(target); err != nil {
				return ConfirmResult{}, err
			}
		}
		if err := store.PublishNewContext(ctx, target, raw); err != nil {
			if publicationCommitted(err) {
				result.Warnings = append(result.Warnings, "handoff-prepared-session-not-committed")
				return result, err
			}
			return ConfirmResult{}, err
		}
	} else {
		return ConfirmResult{}, err
	}
	session.Status = value.Status
	session.Revision++
	session.UpdatedAt = now
	session.HandoffSHA256 = digest
	session.Lifecycle = Lifecycle{Status: "open", LastActivityAt: now}
	session.Transitions = append(session.Transitions, Transition{At: now, From: "awaiting-confirmation", To: value.Status})
	if len(session.Transitions) > 100 {
		session.Transitions = session.Transitions[len(session.Transitions)-100:]
	}
	committed, err := encode(session)
	if err != nil {
		return ConfirmResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ConfirmResult{}, err
	}
	sessionPath, _ := path(id)
	if beforePublish != nil {
		if err := beforePublish(sessionPath); err != nil {
			return ConfirmResult{}, err
		}
	}
	if err := writeLoaded(ctx, store, sessionPath, loaded, committed); err != nil {
		if publicationCommitted(err) {
			result.OperationCommitted = true
			result.Warnings = append(result.Warnings, "handoff-committed-current-pointer-not-updated")
			return result, err
		}
		return ConfirmResult{}, err
	}
	result.OperationCommitted = true
	// This single session publication commits the handoff. The current pointer
	// is derived and never authorizes a task without reading its own record.
	if afterSession != nil {
		if err := afterSession(); err != nil {
			return result, err
		}
	}
	if pointer.Revision == session.BaseCurrentRevision {
		next := currentPointer{Format: "tenetora-go-current-alignment-v1", RootFingerprint: store.Fingerprint(), Revision: pointer.Revision + 1, ID: id, HandoffSHA256: digest}
		raw, _ := json.Marshal(next)
		if beforePublish != nil {
			if err := beforePublish(currentPath); err != nil {
				result.Warnings = append(result.Warnings, "handoff-committed-current-pointer-not-updated")
				return result, err
			}
		}
		if err := writeLoaded(ctx, store, currentPath, pointerInput, raw); err != nil {
			if publicationCommitted(err) {
				result.CurrentPointerUpdated = true
				result.Warnings = append(result.Warnings, "handoff-committed-current-pointer-unconfirmed")
				return result, err
			}
			result.Warnings = append(result.Warnings, "handoff-committed-current-pointer-not-updated")
			return result, err
		} else {
			result.CurrentPointerUpdated = true
		}
	}
	return result, nil
}

func HandoffForOwner(ctx context.Context, store *safeio.Store, id, owner string) (Handoff, error) {
	if err := ctx.Err(); err != nil {
		return Handoff{}, err
	}
	session, err := readContext(ctx, store, id)
	if err != nil {
		return Handoff{}, err
	}
	if owner != session.Identity.OwnerID {
		return Handoff{}, errors.New("handoff owner mismatch")
	}
	return readHandoff(store, session)
}

func EffectiveLifecycle(session Session, now time.Time) string {
	if !confirmed(session.Status) {
		return ""
	}
	if session.Lifecycle.Status == "open" && !now.Before(session.Lifecycle.LastActivityAt.Add(OpenGoalLease)) {
		return "expired"
	}
	return session.Lifecycle.Status
}

func Archive(ctx context.Context, store *safeio.Store, id, owner string, now time.Time) (Session, error) {
	return archive(ctx, store, id, owner, now, nil)
}

func archive(ctx context.Context, store *safeio.Store, id, owner string, now time.Time, beforePublish func() error) (Session, error) {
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
	value, loaded, err := readContextVersion(ctx, store, id)
	if err != nil {
		return Session{}, err
	}
	if value.Identity.OwnerID != owner {
		return Session{}, errors.New("alignment lifecycle owner mismatch")
	}
	if _, err := readHandoff(store, value); err != nil {
		return Session{}, err
	}
	if EffectiveLifecycle(value, now) != "open" || now.Before(value.UpdatedAt) {
		return Session{}, errors.New("terminal or expired alignment lifecycle cannot be reopened or overwritten")
	}
	value.Lifecycle.Status = "archived"
	value.Lifecycle.ClosedAt = now
	value.Lifecycle.LastActivityAt = now
	value.UpdatedAt = now
	value.Revision++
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

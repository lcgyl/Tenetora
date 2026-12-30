package alignment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const TransferDirectory = Directory + "/transfers"
const TransferFormat = "tenetora-go-alignment-transfer-v1"
const transferLimit = 192

var transferIDPattern = lazypattern.New(`^gtransfer-[0-9a-f]{32}$`)
var transferTokenPattern = lazypattern.New(`^gtr1_[A-Za-z0-9_-]{43}$`)

// A transfer copies the selected immutable context. It never transfers an
// execution attempt, confirmation, or permission to execute the source goal.
type TransferRequest struct {
	SourceSessionID, SourceOwnerID, TargetOwnerID, TargetContinuityID, GoalFingerprint string
	TTLDays                                                                            int
}
type TransferAccept struct {
	RequestID, TargetOwnerID, TargetContinuityID, GoalFingerprint, Token string
}

// SourceOwnerID is the revoking actor; either original endpoint may revoke.
type TransferRevoke struct{ RequestID, SourceOwnerID string }
type TransferSummary struct {
	RequestID          string    `json:"request_id"`
	Status             string    `json:"status"`
	SourceSessionID    string    `json:"source_session_id"`
	SourceOwnerID      string    `json:"source_owner_id"`
	TargetOwnerID      string    `json:"target_owner_id"`
	TargetContinuityID string    `json:"target_conversation_continuity_id"`
	GoalFingerprint    string    `json:"goal_fingerprint"`
	AcceptedSessionID  string    `json:"accepted_session_id"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	RecoveryRequired   bool      `json:"recovery_required"`
}
type TransferIssue struct {
	Summary            TransferSummary `json:"transfer"`
	Token              string          `json:"transfer_token,omitempty"`
	OperationCommitted bool            `json:"operation_committed"`
}
type TransferOutcome struct {
	CommitmentUnknown  bool            `json:"commitment_unknown,omitempty"`
	Summary            TransferSummary `json:"transfer"`
	Session            *Session        `json:"session,omitempty"`
	OperationCommitted bool            `json:"operation_committed"`
	RecoveryRequired   bool            `json:"recovery_required"`
}
type TransferPins struct{ Sessions, Handoffs map[string]bool }

type transferRecord struct {
	rawSHA256             string          // first observed wire bytes, never serialized
	ID                    string          `json:"request_id"`
	Root                  string          `json:"root_fingerprint"`
	SourceSessionID       string          `json:"source_session_id"`
	SourceOwnerID         string          `json:"source_owner_id"`
	TargetOwnerID         string          `json:"target_owner_id"`
	TargetContinuityID    string          `json:"target_conversation_continuity_id"`
	GoalFingerprint       string          `json:"goal_fingerprint"`
	SourceHandoffSHA256   string          `json:"source_handoff_sha256"`
	SourceHandoffRevision uint64          `json:"source_handoff_revision"`
	TokenDigest           string          `json:"token_digest"`
	Status                string          `json:"status"`
	CreatedAt             time.Time       `json:"created_at"`
	ExpiresAt             time.Time       `json:"expires_at"`
	AcceptedAt            time.Time       `json:"accepted_at"`
	RevokedAt             time.Time       `json:"revoked_at"`
	AcceptedSessionID     string          `json:"accepted_session_id"`
	Candidate             json.RawMessage `json:"candidate_session"`
}

func transferPath(id string) (string, error) {
	if !transferIDPattern.MatchString(id) {
		return "", errors.New("explicit Go transfer request ID is required; Python transfers are not adopted")
	}
	return TransferDirectory + "/" + id + ".json", nil
}
func transferTargetID(id string) string {
	return "aligng-transfer-" + strings.TrimPrefix(id, "gtransfer-")
}
func transferTokenDigest(token string) string {
	sum := sha256.Sum256([]byte("tenetora-go-transfer-token-v1\x00" + token))
	return hex.EncodeToString(sum[:])
}
func transferSummary(r transferRecord, now time.Time) TransferSummary {
	status := r.Status
	if status == "pending" && !now.Before(r.ExpiresAt) {
		status = "expired"
	}
	return TransferSummary{RequestID: r.ID, Status: status, SourceSessionID: r.SourceSessionID, SourceOwnerID: r.SourceOwnerID, TargetOwnerID: r.TargetOwnerID, TargetContinuityID: r.TargetContinuityID, GoalFingerprint: r.GoalFingerprint, AcceptedSessionID: r.AcceptedSessionID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, RecoveryRequired: r.Status == "accepting"}
}
func validateTransfer(r transferRecord, root, id string) error {
	if r.ID != id || !transferIDPattern.MatchString(r.ID) || r.Root != root || !digestPattern.MatchString(r.Root) || !safeOpaque(r.SourceSessionID, idPattern.Compiled()) || !safeOpaque(r.SourceOwnerID, ownerPattern.Compiled()) || !safeOpaque(r.TargetOwnerID, ownerPattern.Compiled()) || !safeOpaque(r.TargetContinuityID, ownerPattern.Compiled()) || !digestPattern.MatchString(r.GoalFingerprint) || !digestPattern.MatchString(r.SourceHandoffSHA256) || !digestPattern.MatchString(r.TokenDigest) || r.SourceHandoffRevision == 0 || r.SourceHandoffRevision > 1_000_000 {
		return errors.New("invalid Go transfer identity or source binding")
	}
	if r.CreatedAt.IsZero() || r.ExpiresAt.Sub(r.CreatedAt) < 24*time.Hour || r.ExpiresAt.Sub(r.CreatedAt) > 30*24*time.Hour || r.ExpiresAt.Sub(r.CreatedAt)%(24*time.Hour) != 0 {
		return errors.New("invalid transfer lease")
	}
	switch r.Status {
	case "pending":
		if !r.AcceptedAt.IsZero() || !r.RevokedAt.IsZero() || r.AcceptedSessionID != "" || len(r.Candidate) != 0 {
			return errors.New("pending transfer contains a terminal decision")
		}
	case "revoked":
		if r.RevokedAt.Before(r.CreatedAt) || r.RevokedAt.IsZero() || !r.AcceptedAt.IsZero() || r.AcceptedSessionID != "" || len(r.Candidate) != 0 {
			return errors.New("invalid revoked transfer decision")
		}
	case "accepted":
		if r.AcceptedAt.Before(r.CreatedAt) || !r.AcceptedAt.Before(r.ExpiresAt) || !r.RevokedAt.IsZero() || r.AcceptedSessionID != transferTargetID(r.ID) || len(r.Candidate) != 0 {
			return errors.New("invalid terminal transfer decision")
		}
	case "accepting":
		if r.AcceptedAt.Before(r.CreatedAt) || !r.AcceptedAt.Before(r.ExpiresAt) || !r.RevokedAt.IsZero() || r.AcceptedSessionID != transferTargetID(r.ID) || len(r.Candidate) == 0 {
			return errors.New("invalid accepted transfer decision")
		}
		value, err := decode(r.Candidate, root, r.AcceptedSessionID)
		if err != nil || value.Status != "awaiting-confirmation" || value.Identity.OwnerID != r.TargetOwnerID || value.Identity.ConversationID != r.TargetContinuityID || value.Identity.ContinuityID != r.TargetContinuityID || value.Identity.HostSessionID != "" || value.GoalFingerprint != r.GoalFingerprint || len(value.ExecutionAttempts) != 0 || value.HandoffSHA256 != "" || value.Lifecycle != (Lifecycle{}) || !value.CreatedAt.Equal(r.AcceptedAt) {
			return errors.New("transfer candidate is not a fresh unconfirmed target session")
		}
	default:
		return errors.New("unsupported transfer status")
	}
	return nil
}
func encodeTransfer(r transferRecord) ([]byte, error) {
	if err := validateTransfer(r, r.Root, r.ID); err != nil {
		return nil, err
	}
	wire := r
	// strictjson requires every protocol field to be non-null. An empty object
	// explicitly denotes no unfinished candidate; accepted/pending/revoked
	// records never carry a null or inherited session authority.
	if len(wire.Candidate) == 0 {
		wire.Candidate = json.RawMessage(`{}`)
	}
	body, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}{TransferFormat, body, rawDigest(body)})
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, errors.New("transfer record exceeds supported byte bound")
	}
	return raw, nil
}
func decodeTransfer(raw []byte, root, id string) (transferRecord, error) {
	var env struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA256 string          `json:"sha256"`
	}
	if err := strictjson.DecodeFields(raw, &env, "format", "body", "sha256"); err != nil {
		return transferRecord{}, err
	}
	if env.Format != TransferFormat || env.SHA256 != rawDigest(env.Body) {
		return transferRecord{}, errors.New("transfer format or integrity is invalid; legacy transfers are not trusted")
	}
	var r transferRecord
	if err := strictjson.DecodeFields(env.Body, &r, "request_id", "root_fingerprint", "source_session_id", "source_owner_id", "target_owner_id", "target_conversation_continuity_id", "goal_fingerprint", "source_handoff_sha256", "source_handoff_revision", "token_digest", "status", "created_at", "expires_at", "accepted_at", "revoked_at", "accepted_session_id", "candidate_session"); err != nil {
		return r, err
	}
	// An empty object is the explicit non-null absent-candidate representation.
	var emptyCandidate map[string]json.RawMessage
	if err := json.Unmarshal(r.Candidate, &emptyCandidate); err == nil && emptyCandidate != nil && len(emptyCandidate) == 0 {
		r.Candidate = nil
	}
	r.rawSHA256 = rawDigest(raw)
	return r, validateTransfer(r, root, id)
}
func transferMarker(store *safeio.Store) error {
	raw, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	return stateformat.Validate(raw, store)
}
func transferRecords(ctx context.Context, store *safeio.Store) ([]transferRecord, error) {
	entries, err := store.ReadDir(TransferDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return []transferRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(entries) > transferLimit {
		return nil, errors.New("transfer storage bound exceeded; existing records preserved")
	}
	result := []transferRecord{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if transientWrite.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") || !transferIDPattern.MatchString(id) {
			return nil, errors.New("unknown or redirected transfer resource; preserved")
		}
		raw, err := store.ReadFile(TransferDirectory+"/"+entry.Name(), strictjson.MaxBytes)
		if err != nil {
			return nil, err
		}
		r, err := decodeTransfer(raw, store.Fingerprint(), id)
		if err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}
func transferReadLock(ctx context.Context, store *safeio.Store, now time.Time) (func(), bool, error) {
	if store == nil || now.IsZero() {
		return nil, false, errors.New("transfer requires a project and observed current time")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if _, err := store.EntryKind(Directory); errors.Is(err, fs.ErrNotExist) {
		return func() {}, false, nil
	} else if err != nil {
		return nil, false, err
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return nil, false, err
	}
	if err := transferMarker(store); err != nil {
		release()
		return nil, false, err
	}
	return func() { release() }, true, nil
}
func ListTransfers(ctx context.Context, store *safeio.Store, now time.Time) ([]TransferSummary, error) {
	release, exists, err := transferReadLock(ctx, store, now)
	if err != nil {
		return nil, err
	}
	defer release()
	result := []TransferSummary{}
	if !exists {
		return result, nil
	}
	records, err := transferRecords(ctx, store)
	if err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].ID < records[j].ID
		}
		return records[i].CreatedAt.After(records[j].CreatedAt)
	})
	for _, r := range records {
		result = append(result, transferSummary(r, now))
	}
	return result, ctx.Err()
}
func InspectTransfer(ctx context.Context, store *safeio.Store, id string, now time.Time) (TransferSummary, error) {
	target, err := transferPath(id)
	if err != nil {
		return TransferSummary{}, err
	}
	release, exists, err := transferReadLock(ctx, store, now)
	if err != nil {
		return TransferSummary{}, err
	}
	defer release()
	if !exists {
		return TransferSummary{}, fs.ErrNotExist
	}
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if err != nil {
		return TransferSummary{}, err
	}
	r, err := decodeTransfer(raw, store.Fingerprint(), id)
	if err != nil {
		return TransferSummary{}, err
	}
	return transferSummary(r, now), ctx.Err()
}

package alignment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func completionMatches(value Session, receipt completion.Receipt) bool {
	binding := receipt.Binding
	return value.ID == binding.ID && value.RootFingerprint == binding.RootFingerprint && completionIdentityMatches(value.Identity, binding) && value.GoalFingerprint == binding.GoalFingerprint && value.HandoffSHA256 == binding.HandoffSHA256
}

func completionIdentityMatches(identity Identity, binding completion.Binding) bool {
	return sameLogicalIdentity(identity, Identity{OwnerID: binding.OwnerID, ConversationID: binding.ConversationID, ContinuityID: binding.ContinuityID, Tool: binding.Tool})
}

func projectCompletion(ctx context.Context, store *safeio.Store, value Session) (Session, error) {
	if !confirmed(value.Status) {
		return value, nil
	}
	receipt, exists, err := completion.ReadAuthority(ctx, store, value.ID)
	if err != nil {
		return Session{}, err
	}
	return projectCompletionReceipt(store, value, receipt, exists)
}

func projectCompletionSnapshot(ctx context.Context, store *safeio.Store, value Session, journal history.Snapshot) (Session, error) {
	if !confirmed(value.Status) {
		return value, nil
	}
	receipt, exists, err := completion.Read(store, value.ID)
	if err != nil {
		return Session{}, err
	}
	if exists {
		if err := completion.ValidateCandidate(ctx, store, receipt, journal); err != nil {
			return Session{}, err
		}
	}
	return projectCompletionReceipt(store, value, receipt, exists)
}

func projectCompletionReceipt(store *safeio.Store, value Session, receipt completion.Receipt, exists bool) (Session, error) {
	if !exists {
		if value.Lifecycle.Status == "completed" {
			return Session{}, errors.New("completed lifecycle lacks its immutable completion authority")
		}
		return value, nil
	}
	if !completionMatches(value, receipt) {
		return Session{}, errors.New("completion authority differs from the current task binding")
	}
	if err := AuditCompletionHandoff(store, receipt); err != nil {
		return Session{}, err
	}
	if value.Lifecycle.Status == "completed" {
		if value.Lifecycle.CompletionProof != receipt.Proof || value.Lifecycle.ClosedAt != receipt.CommittedAt {
			return Session{}, errors.New("completion routing projection conflicts with authority")
		}
		return value, nil
	}
	value.Lifecycle = Lifecycle{Status: "completed", LastActivityAt: receipt.CommittedAt, ClosedAt: receipt.CommittedAt, CompletionProof: receipt.Proof}
	if value.UpdatedAt.Before(receipt.CommittedAt) {
		value.UpdatedAt = receipt.CommittedAt
	}
	value.Revision++
	return value, validate(value)
}

type CompletionProjection struct {
	Receipt   completion.Receipt
	Projected bool
	Warnings  []string
}

// CommitCompletion serializes the goal with its immutable commit. The caller
// already owns the claim lock; its callback may then own the history lock,
// consume that retained snapshot and publish the receipt. No callback may
// reacquire alignment or history locks in reverse order.
func CommitCompletion(ctx context.Context, store *safeio.Store, id string, actor Identity, proof string, now time.Time, commit func(Session, Handoff) (completion.Receipt, error)) (CompletionProjection, error) {
	if err := ValidateClaimIdentity(actor); err != nil {
		return CompletionProjection{}, err
	}
	if _, err := path(id); err != nil {
		return CompletionProjection{}, err
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return CompletionProjection{}, err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return CompletionProjection{}, err
	}
	value, before, err := readContextVersion(ctx, store, id)
	if err != nil {
		return CompletionProjection{}, err
	}
	stored := value.Identity
	if !sameLogicalIdentity(actor, stored) || actor.ConversationID == "" || actor.Tool == "unknown" {
		return CompletionProjection{}, errors.New("completion task identity mismatch")
	}
	if !confirmed(value.Status) || now.Before(value.UpdatedAt) {
		return CompletionProjection{}, errors.New("completion requires a confirmed task and valid clock")
	}
	lifecycle := EffectiveLifecycle(value, now)
	if lifecycle != "open" && (lifecycle != "completed" || value.Lifecycle.CompletionProof != proof) {
		return CompletionProjection{}, errors.New("closed or expired goal cannot receive a new completion")
	}
	handoff, err := readHandoff(store, value)
	if err != nil {
		return CompletionProjection{}, err
	}
	target, _ := path(id)
	beforeSHA := sha256.Sum256(before)
	receipt, err := commit(value, handoff)
	if err != nil {
		return CompletionProjection{Receipt: receipt}, err
	}
	if receipt.Proof != proof || !completionMatches(value, receipt) {
		return CompletionProjection{}, errors.New("completion callback returned another goal or proof")
	}
	result := CompletionProjection{Receipt: receipt, Projected: true, Warnings: []string{}}
	next := value
	next.Lifecycle = Lifecycle{Status: "completed", LastActivityAt: receipt.CommittedAt, ClosedAt: receipt.CommittedAt, CompletionProof: receipt.Proof}
	if next.UpdatedAt.Before(receipt.CommittedAt) {
		next.UpdatedAt = receipt.CommittedAt
	}
	// A read projection may already have incremented the visible revision.
	if value.Lifecycle.Status != "completed" {
		next.Revision++
	}
	raw, err := encode(next)
	if err == nil && bytes.Equal(before, raw) {
		return result, nil
	}
	if err == nil {
		err = store.ReplaceIfDigest(ctx, target, hex.EncodeToString(beforeSHA[:]), raw, strictjson.MaxBytes)
	}
	if err != nil {
		result.Projected = publicationCommitted(err)
		warning := "completion-committed-routing-projection-pending"
		if result.Projected {
			warning = "completion-committed-routing-projection-unconfirmed"
		}
		result.Warnings = append(result.Warnings, warning)
	}
	return result, nil
}

// Existing live handoff bytes remain authoritative and must not be ignored
// merely because a durable completion exists. A legitimately pruned handoff
// is different from an existing modified/redirected object.
func AuditCompletionHandoff(store *safeio.Store, receipt completion.Receipt) error {
	target, err := handoffPath(receipt.Binding.HandoffSHA256)
	if err != nil {
		return err
	}
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	value, err := decodeHandoff(raw, store.Fingerprint(), receipt.Binding.ID, receipt.Binding.HandoffSHA256)
	if err != nil {
		return err
	}
	frozen := value.Frozen
	if !completionIdentityMatches(frozen.Identity, receipt.Binding) || frozen.GoalFingerprint != receipt.Binding.GoalFingerprint {
		return errors.New("live handoff differs from durable completion binding")
	}
	return nil
}

// AuditPreparedHandoff performs no lifecycle/history reads and acquires no
// locks. The completion transaction already owns alignment then history.
func AuditPreparedHandoff(store *safeio.Store, session Session, expected string) error {
	if session.HandoffSHA256 != expected {
		return errors.New("prepared handoff identity changed")
	}
	_, err := readHandoff(store, session)
	return err
}

func ReconcileCompletion(ctx context.Context, store *safeio.Store, receipt completion.Receipt) ([]string, error) {
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return []string{"completion-routing-reconcile-unavailable"}, nil
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return []string{"completion-routing-reconcile-unavailable"}, err
	}
	target, err := path(receipt.Binding.ID)
	if err != nil {
		return nil, err
	}
	raw, err := store.ReadFile(target, strictjson.MaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return []string{"completion-routing-record-pruned"}, nil
	}
	if err != nil {
		return []string{"completion-routing-record-invalid-preserved"}, nil
	}
	value, err := decode(raw, store.Fingerprint(), receipt.Binding.ID)
	if err != nil {
		return []string{"completion-routing-record-invalid-preserved"}, nil
	}
	projected, err := projectCompletion(ctx, store, value)
	if err != nil {
		return nil, err
	}
	if !completionMatches(projected, receipt) || projected.Lifecycle.CompletionProof != receipt.Proof {
		return nil, errors.New("routing projection belongs to another completion")
	}
	next, err := encode(projected)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(raw, next) {
		return []string{}, nil
	}
	sum := sha256.Sum256(raw)
	if err := store.ReplaceIfDigest(ctx, target, hex.EncodeToString(sum[:]), next, strictjson.MaxBytes); err != nil {
		if publicationCommitted(err) {
			return []string{"completion-committed-routing-projection-unconfirmed"}, nil
		}
		return []string{"completion-committed-routing-projection-pending"}, nil
	}
	return []string{}, nil
}

package alignment

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// ClaimContext is a task binding, not a completion authorization. An active
// task can carry partial evidence; only a later completion gate may consume
// an audited handoff and close its lifecycle.
type ClaimContext struct {
	ID              string `json:"alignment_id"`
	GoalFingerprint string `json:"goal_fingerprint"`
	HandoffSHA256   string `json:"handoff_sha256"`
	Status          string `json:"alignment_status"`
	Lifecycle       string `json:"lifecycle_status"`
	AttemptID       string `json:"execution_attempt_id"`
	AttemptStatus   string `json:"execution_attempt_status"`
}

func ValidateClaimIdentity(actor Identity) error {
	if !validIdentity(actor) || actor.HostSessionID == "" {
		return errors.New("Go claims require an explicit owner and host session identity")
	}
	return nil
}

func (value ClaimContext) Validate() error {
	if value.ID == "" {
		if value != (ClaimContext{}) {
			return errors.New("unbound claim must not invent task authority")
		}
		return nil
	}
	if !safeOpaque(value.ID, idPattern.Compiled()) || !digestPattern.MatchString(value.GoalFingerprint) || (value.HandoffSHA256 != "" && !digestPattern.MatchString(value.HandoffSHA256)) {
		return errors.New("invalid claim task binding")
	}
	if value.Status == "" || confirmed(value.Status) != (value.HandoffSHA256 != "") || confirmed(value.Status) != (value.Lifecycle != "") {
		return errors.New("claim task status and handoff authority disagree")
	}
	for _, item := range []string{value.Status, value.Lifecycle, value.AttemptID, value.AttemptStatus} {
		if item != "" && !safeOpaque(item, ownerPattern.Compiled()) {
			return errors.New("invalid claim task metadata")
		}
	}
	if (value.AttemptID == "") != (value.AttemptStatus == "") {
		return errors.New("claim attempt binding is incomplete")
	}
	return nil
}

// SameAuthority excludes lifecycle/attempt status telemetry. Closing a task
// does not rewrite historical partial evidence into completion evidence.
func (value ClaimContext) SameAuthority(other ClaimContext) bool {
	return value.ID == other.ID && value.GoalFingerprint == other.GoalFingerprint && value.HandoffSHA256 == other.HandoffSHA256 && value.AttemptID == other.AttemptID
}

// ExecutionMetadata describes a declared attempt; it is never actor identity
// or execution/approval authority.
type ExecutionMetadata struct{ Provider, Model string }

func BindClaim(ctx context.Context, store *safeio.Store, id string, actor Identity, attempt string, now time.Time) (ClaimContext, error) {
	value, _, err := BindClaimWithExecutionMetadata(ctx, store, id, actor, attempt, now)
	return value, err
}

func BindClaimWithExecutionMetadata(ctx context.Context, store *safeio.Store, id string, actor Identity, attempt string, now time.Time) (ClaimContext, ExecutionMetadata, error) {
	if err := ValidateClaimIdentity(actor); err != nil || now.IsZero() {
		return ClaimContext{}, ExecutionMetadata{}, errors.New("claim task identity or clock is invalid")
	}
	if attempt != "" && (id == "" || actor.ContinuityID == "" || !safeOpaque(attempt, idPattern.Compiled())) {
		return ClaimContext{}, ExecutionMetadata{}, errors.New("claim attempt requires an explicit task and stable continuity")
	}
	if id != "" {
		if _, err := path(id); err != nil {
			return ClaimContext{}, ExecutionMetadata{}, err
		}
	}
	if _, err := store.EntryKind(Directory); errors.Is(err, fs.ErrNotExist) && id == "" {
		return ClaimContext{}, ExecutionMetadata{}, nil
	} else if err != nil {
		return ClaimContext{}, ExecutionMetadata{}, err
	}
	marker, err := store.ReadFile(stateformat.Directory+"/format.json", strictjson.MaxBytes)
	if err != nil || stateformat.Validate(marker, store) != nil {
		return ClaimContext{}, ExecutionMetadata{}, errors.New("claim alignment state marker is invalid")
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return ClaimContext{}, ExecutionMetadata{}, err
	}
	defer release()
	var metadata ExecutionMetadata
	result, err := bindClaimLocked(ctx, store, id, actor, attempt, now, nil, &metadata)
	return result, metadata, err
}

func bindClaimLocked(ctx context.Context, store *safeio.Store, id string, actor Identity, attempt string, now time.Time, journal *history.Snapshot, metadata ...*ExecutionMetadata) (ClaimContext, error) {
	reader := func(id string) (Session, error) {
		if journal == nil {
			return readContext(ctx, store, id)
		}
		return readContextSnapshot(ctx, store, id, *journal)
	}
	if id == "" {
		selection, err := checkGuardSelectionWithReader(ctx, store, GuardRequest{Actor: actor, RiskLevel: "high"}, now, reader)
		if err != nil {
			return ClaimContext{}, err
		}
		if selection.Code == "alignment-selection-required" {
			return ClaimContext{}, errors.New("an owned active or open task exists; select its alignment ID for the claim")
		}
		return ClaimContext{}, nil
	}
	value, err := reader(id)
	if err != nil {
		return ClaimContext{}, err
	}
	stored := value.Identity
	if !sameLogicalIdentity(actor, stored) {
		return ClaimContext{}, errors.New("claim task owner, conversation, continuity or tool mismatch")
	}
	if now.Before(value.UpdatedAt) || !confirmed(value.Status) && (!now.Before(value.ExpiresAt) || value.Status == "abandoned") {
		return ClaimContext{}, errors.New("claim task has expired, was abandoned or has a future timestamp")
	}
	if confirmed(value.Status) {
		if _, err := readHandoff(store, value); err != nil {
			return ClaimContext{}, err
		}
	}
	result := ClaimContext{ID: value.ID, GoalFingerprint: value.GoalFingerprint, HandoffSHA256: value.HandoffSHA256, Status: value.Status, Lifecycle: EffectiveLifecycle(value, now)}
	if attempt != "" {
		for _, candidate := range value.ExecutionAttempts {
			if candidate.ID == attempt && candidate.OwnerID == actor.OwnerID && candidate.ContinuityID == actor.ContinuityID {
				result.AttemptID, result.AttemptStatus = candidate.ID, candidate.Status
				if len(metadata) == 1 && metadata[0] != nil {
					*metadata[0] = ExecutionMetadata{Provider: candidate.Provider, Model: candidate.Model}
				}
			}
		}
		if result.AttemptID == "" {
			return ClaimContext{}, errors.New("claim attempt is not owned by this task and continuity")
		}
	}
	return result, result.Validate()
}

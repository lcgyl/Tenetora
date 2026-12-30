package alignment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type GuardRequest struct {
	ID, Goal, RiskLevel string
	Actor               Identity
	// nil inherits the frozen handoff value; a nonnil empty list explicitly
	// requests an empty field and cannot silently inherit a wider approval.
	Scope, NonGoals, AcceptanceCriteria []string
}

type GuardBinding struct {
	Format                string    `json:"format"`
	RootFingerprint       string    `json:"root_fingerprint"`
	ID                    string    `json:"alignment_id"`
	Actor                 Identity  `json:"identity"`
	Status                string    `json:"alignment_status"`
	Revision              uint64    `json:"revision"`
	GoalFingerprint       string    `json:"goal_fingerprint"`
	HandoffSHA256         string    `json:"handoff_sha256"`
	ConfirmationAssurance string    `json:"confirmation_assurance"`
	ConfirmationEventID   string    `json:"confirmation_event_id"`
	AcceptedRisks         []string  `json:"accepted_risks"`
	ExpiresAt             time.Time `json:"expires_at"`
}

type GuardResult struct {
	Format             string        `json:"format"`
	Action             string        `json:"action"`
	RiskLevel          string        `json:"risk_level"`
	Status             string        `json:"status"`
	Code               string        `json:"code"`
	Warning            bool          `json:"warning"`
	AlignmentVerified  bool          `json:"alignment_verified"`
	AlignmentProof     string        `json:"alignment_proof,omitempty"`
	Binding            *GuardBinding `json:"binding,omitempty"`
	AuthorizationScope []string      `json:"authorization_scope"`
	DoesNotAuthorize   []string      `json:"does_not_authorize"`
}

func guardResult(risk, code string, pass, warning bool) GuardResult {
	status := "fail"
	if pass {
		status = "pass"
	}
	return GuardResult{Format: "tenetora-go-alignment-guard-v1", Action: "alignment", RiskLevel: risk, Status: status, Code: code, Warning: warning,
		AuthorizationScope: []string{"decision-alignment-only"}, DoesNotAuthorize: []string{"implementation", "commit", "push", "deployment", "release"}}
}

func guardAbsent(risk string) GuardResult {
	switch risk {
	case "low":
		return guardResult(risk, "alignment-not-required", true, false)
	case "medium":
		return guardResult(risk, "alignment-recommended", true, true)
	default:
		return guardResult(risk, "alignment-required", false, false)
	}
}

func guardWarning(risk, code string) GuardResult {
	return guardResult(risk, code, risk != "high", risk != "high")
}

func validGuardHints(actor Identity) bool {
	if actor.OwnerID != "" && !safeOpaque(actor.OwnerID, ownerPattern.Compiled()) || actor.Tool != "" && !safeOpaque(actor.Tool, toolPattern.Compiled()) {
		return false
	}
	for _, value := range []string{actor.HostSessionID, actor.ConversationID, actor.ContinuityID} {
		if value != "" && !safeOpaque(value, ownerPattern.Compiled()) {
			return false
		}
	}
	return true
}

func guardRelated(stored, actor Identity) bool {
	return actor.OwnerID != "" && stored.OwnerID == actor.OwnerID ||
		actor.ConversationID != "" && stored.ConversationID == actor.ConversationID ||
		actor.ContinuityID != "" && stored.ContinuityID == actor.ContinuityID
}

func guardContinuity(actor Identity) string {
	if actor.ContinuityID != "" {
		return actor.ContinuityID
	}
	return actor.ConversationID
}

// Session rotation changes an exact claim actor, but the task ownership
// contract consistently uses explicit continuity or its conversation fallback.
func sameLogicalIdentity(left, right Identity) bool {
	return left.OwnerID == right.OwnerID && left.ConversationID == right.ConversationID && guardContinuity(left) == guardContinuity(right) && left.Tool == right.Tool
}

func checkGuardSelection(ctx context.Context, store *safeio.Store, request GuardRequest, now time.Time) (GuardResult, error) {
	return checkGuardSelectionWithReader(ctx, store, request, now, func(id string) (Session, error) { return readContext(ctx, store, id) })
}

func checkGuardSelectionWithReader(ctx context.Context, store *safeio.Store, request GuardRequest, now time.Time, reader func(string) (Session, error)) (GuardResult, error) {
	entries, err := store.ReadDir(Directory + "/sessions")
	if errors.Is(err, fs.ErrNotExist) {
		return guardAbsent(request.RiskLevel), nil
	}
	if err != nil || len(entries) > 192 {
		return GuardResult{}, errors.New("alignment inventory is unavailable or exceeds its bound")
	}
	closed := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tenetora-write-") && entry.Type().IsRegular() {
			continue
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			return GuardResult{}, errors.New("unsafe alignment inventory entry")
		}
		if err := ctx.Err(); err != nil {
			return GuardResult{}, err
		}
		session, err := reader(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return GuardResult{}, err
		}
		if !guardRelated(session.Identity, request.Actor) {
			continue
		}
		if confirmed(session.Status) {
			if _, err := readHandoff(store, session); err != nil {
				return GuardResult{}, err
			}
			if EffectiveLifecycle(session, now) != "open" {
				closed = true
				continue
			}
		}
		if session.Status == "abandoned" || !confirmed(session.Status) && !now.Before(session.ExpiresAt) {
			closed = true
			continue
		}
		// No task is selected by a host-session ID, a current pointer, a
		// matching goal string, or the existence of one candidate alone.
		return guardResult(request.RiskLevel, "alignment-selection-required", false, false), nil
	}
	if closed {
		return guardWarning(request.RiskLevel, "alignment-goal-closed"), nil
	}
	return guardAbsent(request.RiskLevel), nil
}

func checkedGuardRequest(request GuardRequest) (GuardRequest, error) {
	goal, err := safeText(request.Goal)
	if err != nil || goal == "" || request.RiskLevel != "low" && request.RiskLevel != "medium" && request.RiskLevel != "high" {
		return request, errors.New("alignment guard requires a safe goal and low, medium or high risk level")
	}
	request.Goal = goal
	if request.ID != "" && !safeOpaque(request.ID, idPattern.Compiled()) {
		return request, errors.New("invalid task alignment ID")
	}
	if !validGuardHints(request.Actor) || request.ID != "" && !validIdentity(request.Actor) {
		return request, errors.New("alignment guard requires a valid owner and host identity")
	}
	for _, field := range []*[]string{&request.Scope, &request.NonGoals, &request.AcceptanceCriteria} {
		if len(*field) > 128 {
			return request, errors.New("alignment request list exceeds its bound")
		}
		if *field == nil {
			continue
		}
		copy := make([]string, 0, len(*field))
		for _, value := range *field {
			clean, err := safeText(value)
			if err != nil {
				return request, err
			}
			copy = append(copy, clean)
		}
		*field = copy
	}
	return request, nil
}

// CheckGuard validates one selected task and its immutable handoff under the
// alignment lock. It records no state and never chooses a task implicitly.
func CheckGuard(ctx context.Context, store *safeio.Store, request GuardRequest, now time.Time) (GuardResult, error) {
	return checkGuard(ctx, store, request, now, nil)
}

func checkGuard(ctx context.Context, store *safeio.Store, request GuardRequest, now time.Time, beforeLock func() error) (GuardResult, error) {
	request, err := checkedGuardRequest(request)
	if err != nil || now.IsZero() {
		return GuardResult{}, errors.New("alignment guard request or clock is invalid")
	}
	if err := ctx.Err(); err != nil {
		return GuardResult{}, err
	}
	if _, err := store.EntryKind(Directory); errors.Is(err, fs.ErrNotExist) {
		if request.ID != "" {
			return guardResult(request.RiskLevel, "alignment-task-missing", false, false), nil
		}
		return guardAbsent(request.RiskLevel), nil
	} else if err != nil {
		return GuardResult{}, err
	}
	marker, err := store.ReadFile(stateformat.Directory+"/format.json", strictjson.MaxBytes)
	if err != nil || stateformat.Validate(marker, store) != nil {
		return GuardResult{}, errors.New("alignment Go state marker is invalid")
	}
	if _, err := store.EntryKind(lockPath); err != nil {
		return GuardResult{}, errors.New("alignment lock is missing or unsafe; guard will not recreate it")
	}
	if beforeLock != nil {
		if err := beforeLock(); err != nil {
			return GuardResult{}, err
		}
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return GuardResult{}, err
	}
	defer release()
	if request.ID == "" {
		return checkGuardSelection(ctx, store, request, now)
	}
	session, err := readContext(ctx, store, request.ID)
	if errors.Is(err, fs.ErrNotExist) {
		return guardResult(request.RiskLevel, "alignment-task-missing", false, false), nil
	}
	if err != nil {
		return GuardResult{}, err
	}
	actor, stored := request.Actor, session.Identity
	if !sameLogicalIdentity(actor, stored) {
		return guardResult(request.RiskLevel, "alignment-identity-mismatch", false, false), nil
	}
	if now.Before(session.UpdatedAt) {
		return GuardResult{}, errors.New("alignment state has a future timestamp")
	}
	if !confirmed(session.Status) {
		code := "alignment-session-active"
		if !now.Before(session.ExpiresAt) || session.Status == "abandoned" {
			code = "alignment-session-expired"
		}
		return guardResult(request.RiskLevel, code, false, false), nil
	}
	handoff, err := readHandoff(store, session)
	if err != nil {
		return GuardResult{}, err
	}
	if EffectiveLifecycle(session, now) != "open" {
		return guardWarning(request.RiskLevel, "alignment-goal-closed"), nil
	}
	fields := map[string][]string{}
	for key, requested := range map[string][]string{"scope": request.Scope, "non_goals": request.NonGoals, "acceptance_criteria": request.AcceptanceCriteria} {
		if requested == nil {
			requested = session.Fields[key]
		}
		fields[key] = requested
	}
	if fingerprint(request.Goal, fields) != session.GoalFingerprint {
		return guardWarning(request.RiskLevel, "alignment-stale"), nil
	}
	risks := append([]string{}, handoff.Frozen.Fields["accepted_risks"]...)
	if handoff.Confirmation.AcceptedRisk != "" {
		risks = append(risks, handoff.Confirmation.AcceptedRisk)
	}
	binding := GuardBinding{Format: "tenetora-go-alignment-binding-v1", RootFingerprint: store.Fingerprint(), ID: session.ID, Actor: actor, Status: session.Status, Revision: session.Revision,
		GoalFingerprint: session.GoalFingerprint, HandoffSHA256: session.HandoffSHA256, ConfirmationAssurance: handoff.Confirmation.Assurance, ConfirmationEventID: handoff.Confirmation.EventID,
		AcceptedRisks: risks, ExpiresAt: session.Lifecycle.LastActivityAt.Add(OpenGoalLease)}
	raw, err := json.Marshal(binding)
	if err != nil {
		return GuardResult{}, err
	}
	result := guardResult(request.RiskLevel, "alignment-confirmed", true, false)
	result.AlignmentVerified, result.Binding = true, &binding
	digest := sha256.Sum256(raw)
	result.AlignmentProof = "aligng-proof-" + hex.EncodeToString(digest[:])
	return result, nil
}

// ValidateGuardProof always re-reads current authority. The digest is a
// context binding, not a signature or permission to execute an operation.
func ValidateGuardProof(ctx context.Context, store *safeio.Store, request GuardRequest, proof string, now time.Time) (GuardBinding, error) {
	if !strings.HasPrefix(proof, "aligng-proof-") || !digestPattern.MatchString(strings.TrimPrefix(proof, "aligng-proof-")) {
		return GuardBinding{}, errors.New("only a new Go alignment proof is accepted")
	}
	result, err := CheckGuard(ctx, store, request, now)
	if err != nil {
		return GuardBinding{}, err
	}
	if !result.AlignmentVerified || result.AlignmentProof != proof || result.Binding == nil {
		return GuardBinding{}, errors.New("alignment proof is stale, foreign, mismatched or no longer open")
	}
	return *result.Binding, nil
}

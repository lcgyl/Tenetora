// Package alignment implements new Go task sessions. A task alignment ID is
// distinct from a host session and cannot be inferred from a host identity.
package alignment

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	Format            = "tenetora-go-alignment-session-v1"
	Lease             = time.Hour
	ConfirmationLease = 7 * 24 * time.Hour
	MaxBatchQuestions = 8
)

var (
	idPattern     = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)
	ownerPattern  = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$`)
	toolPattern   = lazypattern.New(`^[a-z][a-z0-9-]{1,31}$`)
	digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)
	fieldNames    = []string{"scope", "non_goals", "decisions", "constraints", "assumptions", "accepted_risks", "approval_boundaries", "acceptance_criteria", "verification", "open_questions"}
)

type Identity struct {
	OwnerID        string `json:"owner_id"`
	ConversationID string `json:"conversation_id"`
	ContinuityID   string `json:"conversation_continuity_id"`
	HostSessionID  string `json:"host_session_id"`
	Tool           string `json:"tool"`
}

type Request struct {
	Revision        uint64    `json:"revision"`
	GoalFingerprint string    `json:"goal_fingerprint"`
	SummarySHA256   string    `json:"summary_sha256"`
	RequestedAt     time.Time `json:"requested_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type Lifecycle struct {
	Status          string    `json:"status"`
	LastActivityAt  time.Time `json:"last_activity_at"`
	ClosedAt        time.Time `json:"closed_at"`
	CompletionProof string    `json:"completion_proof"`
}

type Transition struct {
	At   time.Time `json:"at"`
	From string    `json:"from"`
	To   string    `json:"to"`
}

type Attempt struct {
	ID           string    `json:"execution_attempt_id"`
	OwnerID      string    `json:"owner_id"`
	ContinuityID string    `json:"conversation_continuity_id"`
	Tool         string    `json:"tool"`
	Provider     string    `json:"provider"`
	Model        string    `json:"model"`
	Status       string    `json:"status"`
	BaseRevision uint64    `json:"base_revision"`
	CreatedAt    time.Time `json:"created_at"`
	EndedAt      time.Time `json:"ended_at"`
	Reason       string    `json:"reason"`
}

type Session struct {
	ID                  string              `json:"session_id"`
	RootFingerprint     string              `json:"root_fingerprint"`
	Identity            Identity            `json:"identity"`
	Goal                string              `json:"goal"`
	GoalFingerprint     string              `json:"goal_fingerprint"`
	RiskLevel           string              `json:"risk_level"`
	Status              string              `json:"status"`
	Fields              map[string][]string `json:"fields"`
	Revision            uint64              `json:"revision"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at"`
	ExpiresAt           time.Time           `json:"expires_at"`
	BatchQuestionCount  int                 `json:"batch_question_count"`
	TotalQuestionCount  int                 `json:"total_question_count"`
	CheckpointCount     int                 `json:"checkpoint_count"`
	BlockedReason       string              `json:"blocked_reason"`
	ConfirmationRequest Request             `json:"confirmation_request"`
	ExecutionAttempts   []Attempt           `json:"execution_attempts"`
	Transitions         []Transition        `json:"transitions"`
	BaseCurrentRevision uint64              `json:"base_current_revision"`
	HandoffSHA256       string              `json:"handoff_sha256"`
	Lifecycle           Lifecycle           `json:"lifecycle"`
}

func confirmed(status string) bool { return status == "confirmed" || status == "accepted-with-risks" }

// The full frozen summary includes constraints, decisions, risks and execution
// metadata, not only the narrower goal-routing fingerprint.
func summaryDigest(value Session) string {
	raw, _ := json.Marshal(struct {
		ID, Root, Goal, GoalFingerprint, Risk string
		Identity                              Identity
		Fields                                map[string][]string
		ExecutionAttempts                     []Attempt
	}{value.ID, value.RootFingerprint, value.Goal, value.GoalFingerprint, value.RiskLevel, value.Identity, value.Fields, value.ExecutionAttempts})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func safeText(value string) (string, error) {
	return textpolicy.Safe(value, 4096)
}

func validIdentity(identity Identity) bool {
	if !safeOpaque(identity.OwnerID, ownerPattern.Compiled()) || !safeOpaque(identity.Tool, toolPattern.Compiled()) {
		return false
	}
	for _, value := range []string{identity.ConversationID, identity.ContinuityID, identity.HostSessionID} {
		if value != "" && !safeOpaque(value, ownerPattern.Compiled()) {
			return false
		}
	}
	return true
}

func safeOpaque(value string, pattern *regexp.Regexp) bool {
	return textpolicy.Opaque(value, pattern)
}

// New Go fingerprints deliberately have no Python compatibility. Exact UTF-8
// text and sorted unique whitespace-normalized scope inputs are bound; Unicode
// compatibility/case variants are conservatively distinct, never auto-granted.
func fingerprint(goal string, fields map[string][]string) string {
	normalized := func(values []string) []string {
		unique := map[string]bool{}
		for _, value := range values {
			unique[strings.Join(strings.Fields(value), " ")] = true
		}
		result := make([]string, 0, len(unique))
		for value := range unique {
			result = append(result, value)
		}
		sort.Strings(result)
		return result
	}
	raw, _ := json.Marshal(struct {
		Format                    string
		Goal                      string
		Scope, NonGoals, Criteria []string
	}{"tenetora-go-goal-v1", goal, normalized(fields["scope"]), normalized(fields["non_goals"]), normalized(fields["acceptance_criteria"])})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func updateFields(session *Session, updates map[string][]string) error {
	for field, values := range updates {
		current, ok := session.Fields[field]
		if !ok {
			return errors.New("unknown alignment list field")
		}
		for _, value := range values {
			clean, err := safeText(value)
			if err != nil {
				return err
			}
			found := false
			for _, existing := range current {
				if existing == clean {
					found = true
					break
				}
			}
			if !found {
				current = append(current, clean)
			}
		}
		if len(current) > 128 {
			return errors.New("alignment list exceeds its bound")
		}
		session.Fields[field] = current
	}
	session.GoalFingerprint = fingerprint(session.Goal, session.Fields)
	return nil
}

func newSession(id, root, goal, risk string, identity Identity, fields map[string][]string, now time.Time) (Session, error) {
	goal, err := safeText(goal)
	if err != nil {
		return Session{}, err
	}
	if !safeOpaque(id, idPattern.Compiled()) || id == identity.HostSessionID || !digestPattern.MatchString(root) || !validIdentity(identity) || now.IsZero() {
		return Session{}, errors.New("invalid alignment identity, root or time")
	}
	if risk != "low" && risk != "medium" && risk != "high" {
		return Session{}, errors.New("alignment risk level is required")
	}
	value := Session{ID: id, RootFingerprint: root, Identity: identity, Goal: goal, RiskLevel: risk, Status: "active", Fields: map[string][]string{}, Revision: 1, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(Lease), ExecutionAttempts: []Attempt{}, Transitions: []Transition{{At: now, From: "idle", To: "active"}}}
	for _, field := range fieldNames {
		value.Fields[field] = []string{}
	}
	if err := updateFields(&value, fields); err != nil {
		return Session{}, err
	}
	return value, nil
}

func active(status string) bool {
	return status == "active" || status == "checkpoint" || status == "paused" || status == "blocked" || status == "awaiting-confirmation"
}

func (s Session) EffectiveStatus(now time.Time) (string, bool) {
	if active(s.Status) && !now.Before(s.ExpiresAt) {
		actionable := s.Status == "awaiting-confirmation"
		for _, attempt := range s.ExecutionAttempts {
			actionable = actionable || attempt.Status == "running"
		}
		return "expired", actionable
	}
	return s.Status, false
}

type Mutation struct {
	Action        string
	Text          string
	Fields        map[string][]string
	AttemptID     string
	Provider      string
	Model         string
	AttemptStatus string
	Reason        string
	ContinuityID  string
}

// Advance returns a copy. An invalid transition cannot partially change its
// caller's fields, request or attempts; persistence applies one atomic CAS.
func Advance(original Session, actor Identity, mutation Mutation, now time.Time) (Session, error) {
	if err := validate(original); err != nil {
		return Session{}, err
	}
	if actor.OwnerID != original.Identity.OwnerID || (actor.ConversationID != "" && actor.ConversationID != original.Identity.ConversationID) {
		return Session{}, errors.New("alignment owner or conversation mismatch")
	}
	if now.Before(original.UpdatedAt) {
		return Session{}, errors.New("alignment clock moved before the last update")
	}
	raw, marshalErr := json.Marshal(original)
	if marshalErr != nil {
		return Session{}, marshalErr
	}
	var value Session
	if err := json.Unmarshal(raw, &value); err != nil {
		return Session{}, err
	}
	status, _ := value.EffectiveStatus(now)
	if status == "abandoned" || confirmed(status) {
		return Session{}, errors.New("terminal alignment cannot be resumed")
	}
	if status == "expired" && mutation.Action != "abandon" && !(mutation.Action == "resume" && value.Status == "awaiting-confirmation") {
		return Session{}, errors.New("alignment lease expired; start a new task")
	}
	target := value.Status
	allowed := func(states ...string) bool {
		for _, item := range states {
			if item == value.Status {
				return true
			}
		}
		return false
	}
	switch mutation.Action {
	case "record-decision":
		if !allowed("active") {
			return Session{}, errors.New("decision requires active alignment")
		}
		if err := updateFields(&value, map[string][]string{"decisions": {mutation.Text}}); err != nil {
			return Session{}, err
		}
		value.BatchQuestionCount++
		value.TotalQuestionCount++
		if value.BatchQuestionCount >= MaxBatchQuestions {
			target = "checkpoint"
			value.CheckpointCount++
		}
	case "checkpoint":
		if !allowed("active") {
			return Session{}, errors.New("checkpoint requires active alignment")
		}
		target = "checkpoint"
		value.CheckpointCount++
	case "pause":
		if !allowed("active", "checkpoint", "awaiting-confirmation") {
			return Session{}, errors.New("pause is invalid for current status")
		}
		target = "paused"
	case "block":
		if !active(value.Status) {
			return Session{}, errors.New("block requires live alignment")
		}
		reason, err := safeText(mutation.Text)
		if err != nil {
			return Session{}, err
		}
		value.BlockedReason = reason
		target = "blocked"
	case "resume":
		if !allowed("checkpoint", "paused", "blocked", "awaiting-confirmation") {
			return Session{}, errors.New("resume is invalid for current status")
		}
		if value.Status == "checkpoint" || value.BatchQuestionCount == MaxBatchQuestions {
			value.BatchQuestionCount = 0
		}
		target = "active"
		value.BlockedReason = ""
		value.ConfirmationRequest = Request{}
	case "await-confirmation":
		if !allowed("active", "checkpoint") {
			return Session{}, errors.New("confirmation request requires active/checkpoint alignment")
		}
		target = "awaiting-confirmation"
	case "heartbeat":
		if !active(value.Status) {
			return Session{}, errors.New("heartbeat requires live alignment")
		}
	case "abandon":
		if !active(value.Status) {
			return Session{}, errors.New("abandon requires live or expired alignment")
		}
		target = "abandoned"
		value.ConfirmationRequest = Request{}
	case "execution-start":
		if value.Status != "active" || value.Identity.ContinuityID == "" || mutation.ContinuityID != value.Identity.ContinuityID {
			return Session{}, errors.New("execution requires active alignment and explicit matching continuity")
		}
		if !safeOpaque(mutation.AttemptID, ownerPattern.Compiled()) {
			return Session{}, errors.New("valid execution attempt ID is required")
		}
		for _, attempt := range value.ExecutionAttempts {
			if attempt.ID == mutation.AttemptID {
				return Session{}, errors.New("execution attempt already exists")
			}
		}
		if len(value.ExecutionAttempts) >= 64 {
			return Session{}, errors.New("execution attempts exceed bound")
		}
		provider, err := safeText(mutation.Provider)
		if err != nil {
			return Session{}, err
		}
		model, err := safeText(mutation.Model)
		if err != nil {
			return Session{}, err
		}
		tool := actor.Tool
		if tool == "" || tool == "unknown" {
			tool = value.Identity.Tool
		}
		if !safeOpaque(tool, toolPattern.Compiled()) {
			return Session{}, errors.New("invalid execution tool identity")
		}
		value.ExecutionAttempts = append(value.ExecutionAttempts, Attempt{ID: mutation.AttemptID, OwnerID: value.Identity.OwnerID, ContinuityID: mutation.ContinuityID, Tool: tool, Provider: provider, Model: model, Status: "running", BaseRevision: value.Revision, CreatedAt: now})
	case "execution-finish":
		if value.Identity.ContinuityID == "" || mutation.ContinuityID != value.Identity.ContinuityID {
			return Session{}, errors.New("execution continuity mismatch")
		}
		found := false
		for i := range value.ExecutionAttempts {
			attempt := &value.ExecutionAttempts[i]
			if attempt.ID != mutation.AttemptID {
				continue
			}
			found = true
			if attempt.Status != "running" || value.Revision != attempt.BaseRevision+1 {
				return Session{}, errors.New("execution ended or revision changed; reload current state")
			}
			if mutation.AttemptStatus != "completed" && mutation.AttemptStatus != "rate-limited" && mutation.AttemptStatus != "failed" && mutation.AttemptStatus != "cancelled" {
				return Session{}, errors.New("execution terminal status is required")
			}
			if mutation.AttemptStatus != "completed" || mutation.Reason != "" {
				reason, err := safeText(mutation.Reason)
				if err != nil {
					return Session{}, err
				}
				attempt.Reason = reason
			}
			attempt.Status = mutation.AttemptStatus
			attempt.EndedAt = now
		}
		if !found {
			return Session{}, errors.New("execution attempt not found")
		}
	default:
		return Session{}, errors.New("alignment action is not implemented by this state slice")
	}
	if err := updateFields(&value, mutation.Fields); err != nil {
		return Session{}, err
	}
	value.Revision++
	value.Status = target
	value.UpdatedAt = now
	value.ExpiresAt = now.Add(Lease)
	if target == "awaiting-confirmation" {
		value.ExpiresAt = now.Add(ConfirmationLease)
		// A heartbeat can renew a request, but edits to its frozen goal must
		// first resume and create a new summary/request.
		if mutation.Action != "await-confirmation" && summaryDigest(value) != original.ConfirmationRequest.SummarySHA256 {
			return Session{}, errors.New("confirmation goal changed; resume and request confirmation again")
		}
		value.ConfirmationRequest = Request{Revision: value.Revision, GoalFingerprint: value.GoalFingerprint, SummarySHA256: summaryDigest(value), RequestedAt: now, ExpiresAt: value.ExpiresAt}
	} else if target != "active" {
		value.ConfirmationRequest = Request{}
	}
	if target != original.Status {
		value.Transitions = append(value.Transitions, Transition{At: now, From: original.Status, To: target})
		if len(value.Transitions) > 100 {
			value.Transitions = value.Transitions[len(value.Transitions)-100:]
		}
	}
	if err := validate(value); err != nil {
		return Session{}, err
	}
	return value, nil
}

func validate(value Session) error {
	if !safeOpaque(value.ID, idPattern.Compiled()) || value.ID == value.Identity.HostSessionID || !digestPattern.MatchString(value.RootFingerprint) || !validIdentity(value.Identity) || value.Revision == 0 || value.Revision > 1_000_000 {
		return errors.New("invalid alignment identity or revision")
	}
	if !active(value.Status) && value.Status != "abandoned" && !confirmed(value.Status) {
		return errors.New("unsupported alignment status")
	}
	if value.RiskLevel != "low" && value.RiskLevel != "medium" && value.RiskLevel != "high" {
		return errors.New("invalid alignment risk")
	}
	if goal, err := safeText(value.Goal); err != nil || goal != value.Goal {
		return errors.New("invalid alignment goal")
	}
	if value.CreatedAt.IsZero() || value.UpdatedAt.Before(value.CreatedAt) || value.ExpiresAt.IsZero() || (active(value.Status) && (!value.ExpiresAt.After(value.UpdatedAt) || value.ExpiresAt.Sub(value.UpdatedAt) > ConfirmationLease)) {
		return errors.New("invalid alignment lease")
	}
	if len(value.Fields) != len(fieldNames) {
		return errors.New("invalid alignment fields")
	}
	for _, field := range fieldNames {
		items, ok := value.Fields[field]
		if !ok || items == nil || len(items) > 128 {
			return errors.New("invalid alignment list")
		}
		for _, item := range items {
			if clean, err := safeText(item); err != nil || clean != item {
				return errors.New("invalid alignment list text")
			}
		}
	}
	if value.GoalFingerprint != fingerprint(value.Goal, value.Fields) {
		return errors.New("alignment goal fingerprint mismatch")
	}
	if value.BatchQuestionCount < 0 || value.BatchQuestionCount > MaxBatchQuestions || value.TotalQuestionCount < value.BatchQuestionCount || value.CheckpointCount < 0 {
		return errors.New("invalid question budget")
	}
	if value.BlockedReason != "" {
		if clean, err := safeText(value.BlockedReason); err != nil || clean != value.BlockedReason {
			return errors.New("invalid block reason")
		}
	}
	request := value.ConfirmationRequest
	if value.Status == "awaiting-confirmation" || confirmed(value.Status) {
		if (value.Status == "awaiting-confirmation" && request.Revision != value.Revision) || (confirmed(value.Status) && request.Revision >= value.Revision) || request.GoalFingerprint != value.GoalFingerprint || request.SummarySHA256 != summaryDigest(value) || request.RequestedAt.IsZero() || request.RequestedAt.Before(value.CreatedAt) || request.ExpiresAt != value.ExpiresAt {
			return errors.New("invalid confirmation request")
		}
	} else if request != (Request{}) {
		return errors.New("unexpected confirmation request")
	}
	if confirmed(value.Status) {
		if !digestPattern.MatchString(value.HandoffSHA256) || value.Lifecycle.LastActivityAt.IsZero() || value.Lifecycle.LastActivityAt.Before(value.CreatedAt) || value.Lifecycle.LastActivityAt.After(value.UpdatedAt) {
			return errors.New("invalid handoff/lifecycle binding")
		}
		switch value.Lifecycle.Status {
		case "open":
			if !value.Lifecycle.ClosedAt.IsZero() || value.Lifecycle.CompletionProof != "" {
				return errors.New("open goal has terminal lifecycle fields")
			}
		case "archived", "expired":
			if value.Lifecycle.ClosedAt.Before(value.CreatedAt) || value.Lifecycle.ClosedAt.After(value.UpdatedAt) || value.Lifecycle.CompletionProof != "" {
				return errors.New("invalid closed lifecycle")
			}
		case "completed":
			if value.Lifecycle.ClosedAt.Before(value.CreatedAt) || value.Lifecycle.ClosedAt.After(value.UpdatedAt) || !regexp.MustCompile(`^gclaim-[0-9a-f]{32}$`).MatchString(value.Lifecycle.CompletionProof) {
				return errors.New("invalid completed lifecycle")
			}
		default:
			return errors.New("unknown handoff lifecycle")
		}
	} else if value.HandoffSHA256 != "" || value.Lifecycle != (Lifecycle{}) {
		return errors.New("unconfirmed session has handoff authority")
	}
	if value.ExecutionAttempts == nil || len(value.ExecutionAttempts) > 64 || value.Transitions == nil || len(value.Transitions) == 0 || len(value.Transitions) > 100 {
		return errors.New("invalid alignment attempt/transition list")
	}
	seen := map[string]bool{}
	for _, attempt := range value.ExecutionAttempts {
		if !safeOpaque(attempt.ID, ownerPattern.Compiled()) || seen[attempt.ID] || attempt.OwnerID != value.Identity.OwnerID || attempt.ContinuityID == "" || attempt.ContinuityID != value.Identity.ContinuityID || !safeOpaque(attempt.Tool, toolPattern.Compiled()) || attempt.BaseRevision == 0 || attempt.BaseRevision >= value.Revision || attempt.CreatedAt.Before(value.CreatedAt) || attempt.CreatedAt.After(value.UpdatedAt) {
			return errors.New("invalid execution attempt binding")
		}
		seen[attempt.ID] = true
		for _, text := range []string{attempt.Provider, attempt.Model} {
			if clean, err := safeText(text); err != nil || clean != text {
				return errors.New("invalid execution metadata")
			}
		}
		if attempt.Status == "running" {
			if !attempt.EndedAt.IsZero() || attempt.Reason != "" {
				return errors.New("running execution has terminal fields")
			}
		} else {
			if attempt.Status != "completed" && attempt.Status != "rate-limited" && attempt.Status != "failed" && attempt.Status != "cancelled" {
				return errors.New("invalid execution status")
			}
			if attempt.EndedAt.Before(attempt.CreatedAt) || attempt.EndedAt.After(value.UpdatedAt) {
				return errors.New("invalid execution interval")
			}
			if attempt.Status != "completed" || attempt.Reason != "" {
				if clean, err := safeText(attempt.Reason); err != nil || clean != attempt.Reason {
					return errors.New("invalid execution reason")
				}
			}
		}
	}
	for _, transition := range value.Transitions {
		if transition.At.Before(value.CreatedAt) || transition.At.After(value.UpdatedAt) || transition.From == "" || transition.To == "" {
			return errors.New("invalid transition metadata")
		}
	}
	return nil
}

// Package observation defines ordinary native activity facts. It never grants
// state authority, changes guard eligibility, or interprets a candidate as a
// committed mutation. Callers record only after their primary boundary succeeds.
package observation

const Kind = "native-activity-observation-v1"
const Format = "tenetora-go-activity-observation-v1"

type Source struct {
	Kind             string `json:"kind"`
	Revision         uint64 `json:"revision"`
	SHA256           string `json:"sha256"`
	CandidateEventID string `json:"candidate_event_id"`
	SubjectSHA256    string `json:"subject_sha256"`
	PlanSHA256       string `json:"plan_sha256"`
}
type Feature struct {
	Action            string   `json:"action"`
	FeatureID         string   `json:"feature_id"`
	TaskID            string   `json:"task_id"`
	Outcome           string   `json:"outcome"`
	DurationMS        *int64   `json:"duration_ms"`
	DurationBasis     string   `json:"duration_basis"`
	CheckRunID        string   `json:"check_run_id"`
	ExecutionRunIDs   []string `json:"execution_run_ids"`
	DecisionAtStart   string   `json:"decision_at_start"`
	PlanAtStartSHA256 string   `json:"plan_at_start_sha256"`
}
type Dispatch struct {
	ID                 string `json:"dispatch_id"`
	Status             string `json:"status"`
	FindingOutcome     string `json:"finding_outcome"`
	FixRegression      string `json:"fix_regression"`
	VerificationStatus string `json:"verification_status"`
	ResultAssurance    string `json:"result_assurance"`
}
type Plan struct {
	ID               string   `json:"plan_id"`
	Decision         string   `json:"decision"`
	Eligible         bool     `json:"eligible"`
	CheckStatus      string   `json:"check_status"`
	ClaimProofs      []string `json:"claim_proofs"`
	ActorOwnerSHA256 string   `json:"actor_owner_sha256"`
	ActorGoalSHA256  string   `json:"actor_goal_sha256"`
}
type Guard struct {
	Action       string   `json:"action"`
	Status       string   `json:"status"`
	Evaluated    bool     `json:"evaluated"`
	Plan         *Plan    `json:"verification_plan"`
	FailedChecks []string `json:"failed_checks,omitempty"`
}
type Context struct {
	Mode                 string  `json:"mode"`
	FullChars            int64   `json:"full_chars"`
	EmittedChars         int64   `json:"emitted_chars"`
	EstimatedCharsSaved  int64   `json:"estimated_chars_saved"`
	EstimateBasis        string  `json:"estimate_basis"`
	BudgetChars          int64   `json:"budget_chars,omitempty"`
	EstimatedTokens      float64 `json:"estimated_tokens,omitempty"`
	TokenEstimateBasis   string  `json:"token_estimate_basis,omitempty"`
	Truncated            bool    `json:"truncated,omitempty"`
	Degraded             bool    `json:"degraded,omitempty"`
	HighPriorityOverflow bool    `json:"high_priority_overflow,omitempty"`
}
type Event struct {
	Format            string    `json:"format"`
	ID                string    `json:"observation_id"`
	Type              string    `json:"type"`
	Attribution       string    `json:"attribution"`
	Source            Source    `json:"source"`
	MutationCommitted bool      `json:"mutation_committed"`
	QueryFinalized    bool      `json:"query_finalized"`
	Feature           *Feature  `json:"feature,omitempty"`
	Dispatch          *Dispatch `json:"dispatch,omitempty"`
	Guard             *Guard    `json:"guard,omitempty"`
	Context           *Context  `json:"context,omitempty"`
}
type Outcome struct {
	Status          string `json:"status"`
	ObservationID   string `json:"observation_id,omitempty"`
	RecordCommitted bool   `json:"record_committed"`
}

// PostCommitError preserves primary mutation truth for APIs returning a value,
// revision and error. Callers must keep those real values, never return zero
// state/dispatch or claim a rollback because secondary observation storage failed.
type PostCommitError struct {
	Revision uint64
	Outcome  Outcome
	Cause    error
}

func (e *PostCommitError) Error() string {
	return "primary mutation committed; secondary activity observation is unconfirmed"
}
func (e *PostCommitError) Unwrap() error { return e.Cause }

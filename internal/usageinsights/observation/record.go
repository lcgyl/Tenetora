package observation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"slices"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/statepublication"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

var digest = lazypattern.New(`^[0-9a-f]{64}$`)
var eventID = lazypattern.New(`^evtg-[0-9a-f]{32}$`)
var observationID = lazypattern.New(`^gactivity-[0-9a-f]{32}$`)
var featureID = lazypattern.New(`^[a-z0-9][a-z0-9._-]{1,63}$`)
var taskID = lazypattern.New(`^T[0-9]{2,4}$`)
var dispatchID = lazypattern.New(`^dspg-[0-9a-f]{16}$`)
var checkID = lazypattern.New(`^frg-[0-9a-f]{32}$`)
var runID = lazypattern.New(`^vrg-[0-9a-f]{32}$`)
var proofID = lazypattern.New(`^gclaim-[0-9a-f]{32}$`)

func Hash(raw []byte) string     { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func HashValue(value any) string { raw, _ := json.Marshal(value); return Hash(raw) }
func PlanID(plan verificationplan.Plan) string {
	ids := slices.Clone(plan.Reuse.RecordIDs)
	if ids == nil {
		ids = []string{}
	}
	slices.Sort(ids)
	return HashValue(struct {
		Format, Mode, Project, Target, Subject, Decision, Status, Code string
		Scope, Impact, NonImpact, Claims                               []string
		Eligible                                                       bool
	}{plan.Format, plan.Mode, plan.Project, plan.Target, plan.Subject, plan.Decision, plan.Status, plan.Code, plan.Scope, plan.Impact, plan.NonImpact, ids, plan.Reuse.Eligible})
}
func QuerySource(kind string, fact *Guard, subject, plan string) Source {
	source := Source{Kind: kind, SubjectSHA256: subject, PlanSHA256: plan}
	source.SHA256 = HashValue(struct {
		Kind, Subject, Plan string
		Fact                *Guard
	}{kind, subject, plan, fact})
	return source
}

// FeedbackCheck identifies fixed check names safe to show in host context.
func FeedbackCheck(name string) bool {
	switch name {
	case "governance-security", "commit-message", "git-sensitive-paths", "git-secret-scan", "staged-diff-check", "evidence-freshness", "verification-plan":
		return true
	default:
		return false
	}
}
func owner(event Event) string {
	switch event.Type {
	case "feature-delivery":
		return "feature-activity-observer"
	case "subagent-dispatch":
		return "control-activity-observer"
	case "guard-action":
		return "guard-activity-observer"
	case "context-injection":
		return "context-activity-observer"
	}
	return ""
}

func Validate(event Event) error {
	if event.Format != Format || !observationID.MatchString(event.ID) || event.Attribution != "component-observation-not-user-approval" || !digest.MatchString(event.Source.SHA256) {
		return errors.New("native activity schema or attribution is invalid")
	}
	count := 0
	if event.Feature != nil {
		count++
	}
	if event.Dispatch != nil {
		count++
	}
	if event.Guard != nil {
		count++
	}
	if event.Context != nil {
		count++
	}
	if count != 1 {
		return errors.New("native activity must carry one typed fact")
	}
	if event.Feature != nil {
		value := event.Feature
		if event.Type != "feature-delivery" || event.Source.Kind != "feature-state" || !event.MutationCommitted || event.QueryFinalized || event.Source.Revision == 0 || !eventID.MatchString(event.Source.CandidateEventID) || !slices.Contains([]string{"check", "verify", "outcome"}, value.Action) || !featureID.MatchString(value.FeatureID) || !taskID.MatchString(value.TaskID) || !slices.Contains([]string{"accepted", "reopened", "rejected", "unknown", "unlabeled"}, value.Outcome) || value.ExecutionRunIDs == nil {
			return errors.New("native committed feature observation is invalid")
		}
		if value.DurationMS == nil {
			if value.DurationBasis != "unavailable" || value.CheckRunID != "" || len(value.ExecutionRunIDs) != 0 {
				return errors.New("unmeasured delivery has execution metadata")
			}
		} else {
			if *value.DurationMS < 0 || value.DurationBasis != "native-check-wall-time" || !checkID.MatchString(value.CheckRunID) {
				return errors.New("delivery duration lacks a native measured check basis")
			}
			for _, id := range value.ExecutionRunIDs {
				if !runID.MatchString(id) {
					return errors.New("delivery execution ID is not native")
				}
			}
		}
		if !slices.Contains([]string{"reuse", "targeted", "rerun", "unknown"}, value.DecisionAtStart) || value.DecisionAtStart == "unknown" && value.PlanAtStartSHA256 != "" || value.DecisionAtStart != "unknown" && !digest.MatchString(value.PlanAtStartSHA256) {
			return errors.New("feature plan-at-start must be actual or explicitly unknown")
		}
	} else if event.Dispatch != nil {
		value := event.Dispatch
		if event.Type != "subagent-dispatch" || event.Source.Kind != "control-state" || !event.MutationCommitted || event.QueryFinalized || event.Source.Revision == 0 || !eventID.MatchString(event.Source.CandidateEventID) || !dispatchID.MatchString(value.ID) || !slices.Contains([]string{"passed", "blocker", "failed", "unavailable"}, value.Status) || value.ResultAssurance != "declared-metadata" || !slices.Contains([]string{"confirmed", "not-confirmed", "unclear", "not-applicable", "not-recorded"}, value.FindingOutcome) || !slices.Contains([]string{"passed", "failed", "blocked", "not-run", "not-applicable", "not-recorded"}, value.FixRegression) || !slices.Contains([]string{"passed", "failed", "blocked", "not-run", "not-applicable", "not-recorded"}, value.VerificationStatus) {
			return errors.New("native committed dispatch observation is invalid")
		}
	} else if event.Guard != nil {
		value := event.Guard
		if event.Type != "guard-action" || event.MutationCommitted || !event.QueryFinalized || event.Source.Revision != 0 || event.Source.CandidateEventID != "" || !slices.Contains([]string{"git-guard", "alignment-guard", "prompt-guard"}, event.Source.Kind) || !slices.Contains([]string{"commit", "push", "alignment", "external-input"}, value.Action) || !slices.Contains([]string{"pass", "fail", "error"}, value.Status) {
			return errors.New("native finalized guard observation is invalid")
		}
		if !value.Evaluated && value.Status != "error" || event.Source.SHA256 != QuerySource(event.Source.Kind, value, event.Source.SubjectSHA256, event.Source.PlanSHA256).SHA256 {
			return errors.New("guard source projection differs from actual finalized facts")
		}
		if len(value.FailedChecks) > 0 {
			if value.Status != "fail" || event.Source.Kind != "git-guard" || len(value.FailedChecks) > 3 {
				return errors.New("invalid guard feedback checks")
			}
			for i, name := range value.FailedChecks {
				if !FeedbackCheck(name) || slices.Contains(value.FailedChecks[:i], name) {
					return errors.New("unknown or repeated guard feedback check")
				}
			}
		}
		if value.Plan != nil {
			plan := value.Plan
			if event.Source.Kind != "git-guard" || !digest.MatchString(event.Source.SubjectSHA256) || !digest.MatchString(event.Source.PlanSHA256) || plan.ID != event.Source.PlanSHA256 || !slices.Contains([]string{"reuse", "targeted", "rerun"}, plan.Decision) || !slices.Contains([]string{"pass", "fail", "warn"}, plan.CheckStatus) || plan.ClaimProofs == nil || plan.Eligible && (value.Status != "pass" || plan.CheckStatus != "pass" || plan.Decision != "reuse") {
				return errors.New("guard plan is not bound to the finalized native query")
			}
			for _, id := range plan.ClaimProofs {
				if !proofID.MatchString(id) {
					return errors.New("consumed claim ID is not native")
				}
			}
			for _, hash := range []string{plan.ActorOwnerSHA256, plan.ActorGoalSHA256} {
				if hash != "" && !digest.MatchString(hash) {
					return errors.New("actor attribution must be an explicit hash")
				}
			}
		}
	} else {
		value := event.Context
		budgetValid := value.BudgetChars == 0 && value.TokenEstimateBasis == "" && value.EstimatedTokens == 0 || value.BudgetChars > 0 && value.EmittedChars <= value.BudgetChars && value.EstimatedTokens == float64(value.EmittedChars)/4 && value.TokenEstimateBasis == "heuristic_chars_div_4"
		if event.Type != "context-injection" || event.Source.Kind != "context-emission" || event.MutationCommitted || !event.QueryFinalized || event.Source.Revision != 0 || event.Source.CandidateEventID != "" || !slices.Contains([]string{"full", "reference"}, value.Mode) || value.FullChars < 0 || value.FullChars > 1_000_000_000_000 || value.EmittedChars < 0 || value.EmittedChars > 1_000_000_000_000 || value.EstimatedCharsSaved < 0 || value.EstimatedCharsSaved != max(int64(0), value.FullChars-value.EmittedChars) || value.EstimateBasis != "heuristic_chars_div_4" || !budgetValid {
			return errors.New("context observation is not actual bounded emission metadata")
		}
	}
	return nil
}

func sourceConfig(kind string) (statepublication.Config, error) {
	switch kind {
	case "feature-state":
		return statepublication.ConfigForDomain("feature")
	case "control-state":
		return statepublication.ConfigForDomain("control")
	default:
		return statepublication.Config{}, errors.New("unsupported native activity state source")
	}
}

// PublishedState is called under the producer's domain lock. It authenticates
// the actual four-key current wire and its committed publication. A caller that
// also holds history passes its real retained snapshot to avoid lock reentry.
// Neither this function nor historical source validation repairs any state.
func PublishedState(store *safeio.Store, path, format, kind string, revision uint64, bodySHA string, retained ...*history.Snapshot) (Source, error) {
	config, err := sourceConfig(kind)
	if err != nil || store == nil || config.Target != path || config.Format != format || len(retained) > 1 {
		return Source{}, errors.New("native activity source must use the current fixed domain contract")
	}
	var snapshot *history.Snapshot
	if len(retained) == 1 {
		snapshot = retained[0]
	}
	loaded, err := statepublication.LoadLocked(context.Background(), store, config, snapshot)
	if err != nil {
		return Source{}, err
	}
	if !loaded.Present || loaded.Revision != revision || Hash(loaded.Body) != bodySHA || !eventID.MatchString(loaded.Candidate.Body.EventID) {
		return Source{}, errors.New("published source differs from the actual committed native state")
	}
	return Source{Kind: kind, Revision: revision, SHA256: bodySHA, CandidateEventID: loaded.Candidate.Body.EventID}, nil
}

// State sources require the actual retained history snapshot; an index alone
// has no original cursor/terminal chain and cannot prove publication. The index
// argument remains for existing guard/context consumers, which need no state.
func ValidateSource(event Event, _ map[string]history.Event, retained ...history.Snapshot) error {
	if event.Source.Kind != "feature-state" && event.Source.Kind != "control-state" {
		return nil
	}
	if len(retained) != 1 {
		return errors.New("native state activity requires its actual retained publication snapshot")
	}
	return NewSourceValidator(context.Background(), retained[0]).Validate(event)
}

type preparedSource struct {
	validator *statepublication.CandidateValidator
	err       error
}

// SourceValidator belongs to one sequential query over its actual, immutable
// retained snapshot. Each state domain is indexed only when first needed; no
// global/persistent cache or current wire lookup participates in historical
// source validation. Guard/context observations do not prepare a state index.
type SourceValidator struct {
	ctx      context.Context
	snapshot history.Snapshot
	prepared map[string]preparedSource
}

func NewSourceValidator(ctx context.Context, snapshot history.Snapshot) *SourceValidator {
	return &SourceValidator{ctx: ctx, snapshot: snapshot, prepared: map[string]preparedSource{}}
}

func (v *SourceValidator) Validate(event Event) error {
	if v == nil || v.ctx == nil {
		return errors.New("native source validator is unavailable")
	}
	if err := v.ctx.Err(); err != nil {
		return err
	}
	if event.Source.Kind != "feature-state" && event.Source.Kind != "control-state" {
		return nil
	}
	config, err := sourceConfig(event.Source.Kind)
	if err != nil {
		return err
	}
	prepared, exists := v.prepared[config.Domain]
	if !exists {
		prepared.validator, prepared.err = statepublication.PrepareCandidateValidator(v.ctx, v.snapshot, config)
		v.prepared[config.Domain] = prepared
	}
	if prepared.err != nil {
		return errors.Join(errors.New("native activity publication snapshot is invalid"), prepared.err)
	}
	candidate, err := prepared.validator.Validate(event.Source.CandidateEventID, event.Source.Revision, event.Source.SHA256)
	if err != nil {
		return errors.Join(errors.New("native activity source has no authenticated committed publication"), err)
	}
	return validateSourceCandidate(event, candidate)
}

func validateSourceCandidate(event Event, candidate history.Event) error {
	var fields map[string]json.RawMessage
	required := []string{"revision", "state_sha256", statepublication.IntentField}
	if event.Source.Kind == "feature-state" {
		required = append(required, "action", "feature", "task")
	} else {
		required = append(required, "operation", "dispatch_events", "report_events")
	}
	if exact(candidate.Body.Data, &fields, required, nil) != nil {
		return errors.New("native source candidate metadata is invalid")
	}
	var revision uint64
	var hash string
	if json.Unmarshal(fields["revision"], &revision) != nil || json.Unmarshal(fields["state_sha256"], &hash) != nil || revision != event.Source.Revision || hash != event.Source.SHA256 {
		return errors.New("native observation source revision/hash mismatch")
	}
	if event.Feature != nil {
		var feature, task, action string
		if json.Unmarshal(fields["feature"], &feature) != nil || json.Unmarshal(fields["task"], &task) != nil || json.Unmarshal(fields["action"], &action) != nil || feature != event.Feature.FeatureID || task != event.Feature.TaskID || action != event.Feature.Action {
			return errors.New("feature observation differs from its actual candidate")
		}
	}
	if event.Dispatch != nil {
		var dispatches []struct {
			ID     string `json:"dispatch_id"`
			Status string `json:"status"`
		}
		var rawDispatches []json.RawMessage
		var rawReports []json.RawMessage
		var operation string
		if json.Unmarshal(fields["operation"], &operation) != nil || operation == "" || json.Unmarshal(fields["report_events"], &rawReports) != nil || rawReports == nil || json.Unmarshal(fields["dispatch_events"], &rawDispatches) != nil || rawDispatches == nil {
			return errors.New("control source dispatches missing")
		}
		for _, raw := range rawDispatches {
			var fields map[string]json.RawMessage
			if strictjson.Decode(raw, &fields) != nil || fields == nil {
				return errors.New("control dispatch source invalid")
			}
			var row struct {
				ID     string `json:"dispatch_id"`
				Status string `json:"status"`
			}
			if json.Unmarshal(fields["dispatch_id"], &row.ID) != nil || json.Unmarshal(fields["status"], &row.Status) != nil || !dispatchID.MatchString(row.ID) || row.Status == "" {
				return errors.New("control dispatch source has invalid native identity or status")
			}
			dispatches = append(dispatches, row)
		}
		if !slices.ContainsFunc(dispatches, func(row struct {
			ID     string `json:"dispatch_id"`
			Status string `json:"status"`
		}) bool {
			return row.ID == event.Dispatch.ID && row.Status == event.Dispatch.Status
		}) {
			return errors.New("dispatch observation has no matching native source row")
		}
	}
	return nil
}

func decodeActivity(raw history.Event) (Event, error) {
	var value Event
	if raw.Body.Kind != Kind || raw.Body.SessionID != "" || decodeBody(raw.Body.Data, &value) != nil || Validate(value) != nil || raw.Body.OwnerID != owner(value) {
		return value, errors.New("not an exact component-owned native activity observation")
	}
	return value, nil
}

func Decode(raw history.Event, index map[string]history.Event, retained ...history.Snapshot) (Event, error) {
	value, err := decodeActivity(raw)
	if err != nil {
		return value, err
	}
	if err := ValidateSource(value, index, retained...); err != nil {
		return value, err
	}
	return value, nil
}

// DecodeWithValidator shares the same schema and source checks while reusing
// one query's authenticated candidate index for every activity observation.
func DecodeWithValidator(raw history.Event, validator *SourceValidator) (Event, error) {
	value, err := decodeActivity(raw)
	if err != nil {
		return value, err
	}
	if err := validator.Validate(value); err != nil {
		return value, err
	}
	return value, nil
}

func exact(raw []byte, value any, required, nullable []string) error {
	return exactWithOptional(raw, value, required, nil, nullable)
}

func exactWithOptional(raw []byte, value any, required, optional, nullable []string) error {
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil || len(fields) < len(required) || len(fields) > len(required)+len(optional) {
		return errors.New("observation fields are not exact")
	}
	allowed := make(map[string]struct{}, len(required)+len(optional))
	for _, key := range required {
		allowed[key] = struct{}{}
		data, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(data), []byte("null")) && !slices.Contains(nullable, key) {
			return errors.New("observation fields must be explicit and non-null")
		}
	}
	for _, key := range optional {
		allowed[key] = struct{}{}
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return errors.New("observation fields are not exact")
		}
	}
	return strictjson.Decode(raw, value)
}
func decodeBody(raw []byte, value *Event) error {
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil {
		return errors.New("invalid native observation")
	}
	required := []string{"format", "observation_id", "type", "attribution", "source", "mutation_committed", "query_finalized"}
	facts := ""
	for _, name := range []string{"feature", "dispatch", "guard", "context"} {
		if _, ok := fields[name]; ok {
			if facts != "" {
				return errors.New("multiple observation facts")
			}
			facts = name
			required = append(required, name)
		}
	}
	if facts == "" {
		return errors.New("observation fact missing")
	}
	if err := exact(raw, value, required, nil); err != nil {
		return err
	}
	if err := exact(fields["source"], &value.Source, []string{"kind", "revision", "sha256", "candidate_event_id", "subject_sha256", "plan_sha256"}, nil); err != nil {
		return err
	}
	switch facts {
	case "feature":
		return exact(fields[facts], value.Feature, []string{"action", "feature_id", "task_id", "outcome", "duration_ms", "duration_basis", "check_run_id", "execution_run_ids", "decision_at_start", "plan_at_start_sha256"}, []string{"duration_ms"})
	case "dispatch":
		return exact(fields[facts], value.Dispatch, []string{"dispatch_id", "status", "finding_outcome", "fix_regression", "verification_status", "result_assurance"}, nil)
	case "context":
		return exactWithOptional(fields[facts], value.Context, []string{"mode", "full_chars", "emitted_chars", "estimated_chars_saved", "estimate_basis"}, []string{"budget_chars", "estimated_tokens", "token_estimate_basis", "truncated", "degraded", "high_priority_overflow"}, nil)
	case "guard":
		if err := exactWithOptional(fields[facts], value.Guard, []string{"action", "status", "evaluated", "verification_plan"}, []string{"failed_checks"}, []string{"verification_plan"}); err != nil {
			return err
		}
		if value.Guard.Plan != nil {
			var guard map[string]json.RawMessage
			json.Unmarshal(fields[facts], &guard)
			return exact(guard["verification_plan"], value.Guard.Plan, []string{"plan_id", "decision", "eligible", "check_status", "claim_proofs", "actor_owner_sha256", "actor_goal_sha256"}, nil)
		}
	}
	return nil
}

func Record(ctx context.Context, store *safeio.Store, event Event) (Outcome, error) {
	return recordWithAppender(ctx, store, event, nil, history.AppendExistingChecked)
}

// RecordChecked keeps a finalized query tied to the namespace it observed.
// The fence runs after history selects its real inputs, under the append lock.
// It supplies no authorization and never reconstructs the query from history.
func RecordChecked(ctx context.Context, store *safeio.Store, event Event, fence func() error) (Outcome, error) {
	if fence == nil {
		return Outcome{Status: "unconfirmed"}, errors.New("activity requires its original query namespace fence")
	}
	return recordWithAppender(ctx, store, event, fence, history.AppendExistingChecked)
}

type checkedAppender func(context.Context, *safeio.Store, string, string, string, json.RawMessage, func(history.Snapshot) error) (history.Event, error)

func recordWithAppender(ctx context.Context, store *safeio.Store, event Event, fence func() error, appendEvent checkedAppender) (Outcome, error) {
	result := Outcome{Status: "unconfirmed"}
	if store == nil {
		return result, errors.New("activity requires explicit project store")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, err
	}
	event.Format, event.ID, event.Attribution = Format, "gactivity-"+hex.EncodeToString(nonce[:]), "component-observation-not-user-approval"
	result.ObservationID = event.ID
	if err := Validate(event); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		result.Status = "not-applicable"
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return result, err
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return result, err
	}
	_, appendErr := appendEvent(ctx, store, owner(event), "", Kind, raw, func(journal history.Snapshot) error {
		if err := NewSourceValidator(ctx, journal).Validate(event); err != nil {
			return err
		}
		if fence != nil {
			return fence()
		}
		return nil
	})
	if errors.Is(appendErr, history.ErrMissing) {
		result.Status = "not-applicable"
		return result, nil
	}
	if appendErr == nil {
		result.Status, result.RecordCommitted = "recorded", true
		return result, nil
	}
	// A derived-view write can fail after the active record committed. The
	// unique observation ID prevents matching an earlier identical observation.
	readContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	retained, readErr := history.ReadRetained(readContext, store)
	if readErr == nil || errors.Is(readErr, history.ErrView) {
		for _, row := range retained.Events {
			var found Event
			if row.Body.Kind == Kind && row.Body.OwnerID == owner(event) && row.Body.SessionID == "" && decodeBody(row.Body.Data, &found) == nil && found.ID == event.ID && HashValue(found) == HashValue(event) {
				result.Status, result.RecordCommitted = "recorded-view-unconfirmed", true
				break
			}
		}
	}
	return result, appendErr
}

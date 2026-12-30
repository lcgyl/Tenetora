package control

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

var observationIDPattern = lazypattern.New(`^ah-observation-[0-9a-f]{20}$`)

// ObservationResult identifies the state selected and returned by one locked
// host callback transaction. An idempotent result keeps the same revision.
type ObservationResult struct {
	Dispatch       Dispatch
	BeforeRevision uint64
	Revision       uint64
}

// Observation records reported host lifecycle metadata. It is neither an
// attested execution receipt nor a semantic review or authorization result.
type Observation struct {
	ID        string    `json:"observation_id"`
	Status    string    `json:"status"`
	StartedAt time.Time `json:"started_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func defaultObservation() Observation { return Observation{Status: "not-observed"} }
func decodeObservation(raw []byte, value *Observation) error {
	return strictjson.DecodeFields(raw, value, "observation_id", "status", "started_at", "updated_at")
}
func validateObservation(value Observation, dispatchStarted time.Time) error {
	if value.ID == "" {
		if value != defaultObservation() {
			return errors.New("unbound observation contains lifecycle metadata")
		}
		return nil
	}
	if !textpolicy.Opaque(value.ID, observationIDPattern.Compiled()) || !oneOf(value.Status, "running", "completed", "failed", "cancelled") || value.StartedAt.IsZero() || value.StartedAt.Before(dispatchStarted) || value.UpdatedAt.Before(value.StartedAt) || (value.Status == "running" && value.UpdatedAt != value.StartedAt) {
		return errors.New("invalid observation binding or lifecycle time")
	}
	return nil
}

type ObserveOptions struct {
	Role               string
	Trigger            string
	Resolution         Resolution
	ObservationID      string
	ExpectedDispatchID string
}

func observationIndex(record Record, id string) int {
	for i, value := range record.Dispatches {
		if value.Observation.ID == id {
			return i
		}
	}
	return -1
}

func observeChange(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, allowConcurrent bool, operation string, now time.Time, change func(*Record, history.Snapshot) (Dispatch, bool, error)) (ObservationResult, error) {
	if !validIdentity(actor, true) {
		return ObservationResult{}, errors.New("observation requires explicit session and owner")
	}
	if err := requireControlProject(store); err != nil {
		return ObservationResult{}, err
	}
	release, err := lockControlMutation(ctx, store)
	if err != nil {
		return ObservationResult{}, err
	}
	defer release()
	var previous string
	var retained history.Snapshot
	record, err := loadWithJournal(ctx, store, &previous, &retained)
	if err != nil {
		return ObservationResult{}, err
	}
	if expected != 0 && (record.Revision < expected || !allowConcurrent && expected != record.Revision) {
		return ObservationResult{}, errors.New("control revision changed")
	}
	before := record.Revision
	value, changed, err := change(&record, retained)
	if err != nil {
		return ObservationResult{}, err
	}
	if !changed {
		return ObservationResult{Dispatch: value, BeforeRevision: before, Revision: record.Revision}, nil
	}
	// Host callbacks can arrive in a different order from their event times.
	// Keep the event's own timestamps and serialize it at the current control
	// clock. ObserveStop still rejects a stop before that observation's start.
	committedAt := now
	if record.UpdatedAt.After(committedAt) {
		committedAt = record.UpdatedAt
	}
	record, err = commit(ctx, store, record, previous, actor, operation, committedAt, nil, value)
	if err != nil {
		if controlCommitted(err) {
			return ObservationResult{Dispatch: value, BeforeRevision: before, Revision: record.Revision}, err
		}
		return ObservationResult{}, err
	}
	return ObservationResult{Dispatch: value, BeforeRevision: before, Revision: record.Revision}, nil
}

// Candidate history is sufficient to conservatively reject ID reuse, never
// to reconstruct a committed dispatch or grant a semantic result.
func observationSeenInHistory(retained history.Snapshot, id string) (bool, error) {
	for _, event := range retained.Events {
		if !oneOf(event.Body.Kind, "control-state-candidate-v5", "control-state-candidate-v6", "control-state-candidate-v7", "control-state-candidate-v8") {
			continue
		}
		var data struct {
			StateSHA256 string            `json:"state_sha256"`
			Revision    uint64            `json:"revision"`
			Operation   string            `json:"operation"`
			Dispatches  []json.RawMessage `json:"dispatch_events"`
			Reports     []json.RawMessage `json:"report_events"`
			IntentSHA   string            `json:"publication_intent_sha256"`
		}
		fields := []string{"state_sha256", "revision", "operation", "dispatch_events"}
		if event.Body.Kind != "control-state-candidate-v5" {
			fields = append(fields, "report_events")
		}
		if event.Body.Kind == "control-state-candidate-v8" {
			fields = append(fields, "publication_intent_sha256")
		}
		if err := strictjson.DecodeFields(event.Body.Data, &data, fields...); err != nil {
			return false, err
		}
		if !digestPattern.MatchString(data.StateSHA256) || data.Revision == 0 || len(data.Dispatches) > 1 || len(data.Reports) > 1 {
			return false, errors.New("invalid retained control transition metadata")
		}
		for _, raw := range data.Reports {
			if _, err := decodeOwnedReportVersion(raw, event.Body.Kind == "control-state-candidate-v6"); err != nil {
				return false, err
			}
		}
		for _, raw := range data.Dispatches {
			value, err := decodeCompact(raw)
			if err != nil {
				return false, err
			}
			if value.Observation.ID == id {
				return true, nil
			}
		}
	}
	return false, nil
}

func ObserveStart(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, options ObserveOptions, now time.Time) (Dispatch, uint64, error) {
	result, err := observeStart(ctx, store, actor, expected, false, options, now)
	return result.Dispatch, result.Revision, err
}

// ObserveHostStart permits unrelated forward revisions while validating the
// originally selected carrier, actor and dispatch under the mutation lock.
func ObserveHostStart(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, options ObserveOptions, now time.Time) (ObservationResult, error) {
	return observeStart(ctx, store, actor, expected, true, options, now)
}

func observeStart(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, allowConcurrent bool, options ObserveOptions, now time.Time) (ObservationResult, error) {
	options.ObservationID = strings.TrimSpace(options.ObservationID)
	if !textpolicy.Opaque(options.ObservationID, observationIDPattern.Compiled()) {
		return ObservationResult{}, errors.New("observation ID must be an anonymous bounded host identifier")
	}
	resolved, err := ValidateResolution(options.Role, options.Resolution)
	if err != nil {
		return ObservationResult{}, err
	}
	return observeChange(ctx, store, actor, expected, allowConcurrent, "observe-start", now, func(record *Record, retained history.Snapshot) (Dispatch, bool, error) {
		existing := observationIndex(*record, options.ObservationID)
		if existing >= 0 {
			candidate := record.Dispatches[existing]
			if !exactReviewActor(candidate.Identity, actor) || candidate.Role != options.Role || candidate.Resolution != resolved || (options.ExpectedDispatchID != "" && options.ExpectedDispatchID != candidate.ID) {
				return Dispatch{}, false, errors.New("observation ID belongs to a different owner, carrier or dispatch")
			}
			return candidate, false, nil
		}
		seen, err := observationSeenInHistory(retained, options.ObservationID)
		if err != nil {
			return Dispatch{}, false, err
		}
		if seen {
			return Dispatch{}, false, errors.New("observation ID already appears in retained transition history; do not reuse it as a new dispatch")
		}
		activeRole := ""
		if record.Review.Status == "reviewing" {
			activeRole = "code-reviewer"
		} else if record.Review.Status == "fixing" {
			activeRole = "implementer"
		}
		index := -1
		if activeRole != "" {
			if options.ExpectedDispatchID == "" || options.ExpectedDispatchID != record.Review.ActiveDispatchID {
				return Dispatch{}, false, errors.New("active review/fix observation requires its exact dispatch ID")
			}
			index = dispatchIndex(*record, options.ExpectedDispatchID)
			if index < 0 {
				return Dispatch{}, false, errors.New("active observation dispatch is missing")
			}
			candidate := record.Dispatches[index]
			if !exactReviewActor(candidate.Identity, actor) || candidate.Role != activeRole || options.Role != activeRole || candidate.Status != "started" || candidate.Resolution != resolved {
				return Dispatch{}, false, errors.New("observed carrier or owner does not match the active review/fix")
			}
		} else if options.ExpectedDispatchID != "" {
			return Dispatch{}, false, errors.New("dispatch binding requires an active review/fix cycle")
		}
		if index < 0 {
			if options.Role == "implementer" {
				return Dispatch{}, false, errors.New("observed implementer requires an active repair")
			}
			value, err := prepareGeneralDispatch(store, actor, StartOptions{Role: options.Role, Trigger: options.Trigger, Resolution: resolved}, now)
			if err != nil {
				return Dispatch{}, false, err
			}
			if err := makeDispatchRoom(record); err != nil {
				return Dispatch{}, false, err
			}
			value.Association = "general-observed"
			if MatchKind(record.Loop.Identity, actor) == "exact" && record.Loop.Goal != "" {
				value.GoalSHA256 = bytesDigest([]byte(record.Loop.Goal))
			}
			record.Dispatches = append(record.Dispatches, value)
			index = len(record.Dispatches) - 1
		}
		value := record.Dispatches[index]
		if value.Observation.ID != "" {
			if value.Observation.ID != options.ObservationID {
				return Dispatch{}, false, errors.New("active dispatch is already bound to another observation")
			}
			return value, false, nil
		}
		value.Observation = Observation{ID: options.ObservationID, Status: "running", StartedAt: now, UpdatedAt: now}
		record.Dispatches[index] = value
		return value, true, nil
	})
}

func ObserveStop(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, id, expectedDispatch, status string, now time.Time) (Dispatch, uint64, error) {
	result, err := observeStop(ctx, store, actor, expected, false, id, expectedDispatch, status, now)
	return result.Dispatch, result.Revision, err
}

// ObserveHostStop retains the selected observation and exact dispatch while
// accepting unrelated forward changes in the same control namespace.
func ObserveHostStop(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, id, expectedDispatch, status string, now time.Time) (ObservationResult, error) {
	if expectedDispatch == "" {
		return ObservationResult{}, errors.New("host observation requires its selected dispatch ID")
	}
	return observeStop(ctx, store, actor, expected, true, id, expectedDispatch, status, now)
}

func observeStop(ctx context.Context, store *safeio.Store, actor Identity, expected uint64, allowConcurrent bool, id, expectedDispatch, status string, now time.Time) (ObservationResult, error) {
	id = strings.TrimSpace(id)
	status = strings.ToLower(strings.TrimSpace(status))
	if !textpolicy.Opaque(id, observationIDPattern.Compiled()) || !oneOf(status, "completed", "failed", "cancelled") {
		return ObservationResult{}, errors.New("valid observation ID and completed/failed/cancelled status are required")
	}
	return observeChange(ctx, store, actor, expected, allowConcurrent, "observe-stop", now, func(record *Record, _ history.Snapshot) (Dispatch, bool, error) {
		index := observationIndex(*record, id)
		if index < 0 {
			return Dispatch{}, false, errors.New("reported observation was not found")
		}
		value := record.Dispatches[index]
		if !exactReviewActor(value.Identity, actor) || (expectedDispatch != "" && value.ID != expectedDispatch) {
			return Dispatch{}, false, errors.New("reported observation belongs to another owner or dispatch")
		}
		if value.Observation.Status != "running" {
			if value.Observation.Status != status {
				return Dispatch{}, false, errors.New("conflicting terminal observation; original lifecycle preserved")
			}
			return value, false, nil
		}
		if now.Before(value.Observation.UpdatedAt) {
			return Dispatch{}, false, errors.New("observation clock moved backwards")
		}
		value.Observation.Status = status
		value.Observation.UpdatedAt = now
		if value.Status == "started" && status != "completed" {
			options := FinishOptions{Result: "failed", Reason: "host execution " + status}
			if value.Association == "review-cycle" {
				if record.Review.ActiveDispatchID != value.ID || record.Review.Status != "reviewing" {
					return Dispatch{}, false, errors.New("observed reviewer is no longer the active review")
				}
				options.Result = "unavailable"
				preview := value
				preview.Status = "unavailable"
				preview.CompletedAt = now
				if err := recordReviewDebt(record, preview); err != nil {
					return Dispatch{}, false, err
				}
				record.Review.Status = "unavailable"
				record.Review.CompletedAt = now
			} else if value.Association == "fix-cycle" {
				if record.Review.ActiveDispatchID != value.ID || record.Review.Status != "fixing" {
					return Dispatch{}, false, errors.New("observed repair is no longer active")
				}
				record.Review.Status = "failed"
				record.Review.CompletedAt = now
			}
			var err error
			value, err = finishValue(store, value, options, "", false, now)
			if err != nil {
				return Dispatch{}, false, err
			}
		}
		record.Dispatches[index] = value
		return value, true, nil
	})
}

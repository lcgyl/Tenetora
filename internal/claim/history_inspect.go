package claim

import (
	"context"
	"errors"
	"os"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/evidence"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// HistoryInspection exposes advisory facts, never a claim proof or permission.
// JournalCommitted is the exact retained claim event, not a Git commit.
// CompletionCommitted additionally authenticates the immutable goal receipt;
// a journaled completion preparation alone is not a completed goal.
type HistoryInspection struct {
	Kind                string `json:"claim_kind"`
	Status              string `json:"verification_status"`
	JournalCommitted    bool   `json:"journal_committed"`
	CompletionCommitted bool   `json:"completion_committed"`
	CurrentValid        bool   `json:"current_valid"`
	CurrentReasonCode   string `json:"current_reason_code"`
}

// InspectHistory observes one exact native record using the caller's pinned
// store and clock. Failed, blocked, expired or superseded history remains
// observable; corrupt original artifacts or conflicting journal bindings fail.
func InspectHistory(ctx context.Context, store *safeio.Store, id string, now time.Time) (HistoryInspection, error) {
	values, err := InspectHistories(ctx, store, []string{id}, id, now)
	if err != nil {
		return HistoryInspection{}, err
	}
	return values[id], nil
}

// InspectHistories authenticates historical records in one existing claims
// lock and retained-journal observation. Only currentID gets a current source /
// authority projection; other rows explicitly say current-not-requested.
// Native claim/event and original observed-run facts are indexed once, so
// historical traversal does not perform a full journal/Git scan per record.
// Callers must still treat these fields as observation, never operation proof.
func InspectHistories(ctx context.Context, store *safeio.Store, ids []string, currentID string, now time.Time) (map[string]HistoryInspection, error) {
	return inspectHistories(ctx, store, ids, currentID, now, nil)
}

type inspectionIndex struct {
	claims map[string]history.Snapshot
	runs   map[string][]history.Event
}

func indexInspectionHistory(ctx context.Context, journal history.Snapshot) (inspectionIndex, error) {
	index := inspectionIndex{claims: map[string]history.Snapshot{}, runs: map[string][]history.Event{}}
	for _, event := range journal.Events {
		if err := ctx.Err(); err != nil {
			return index, err
		}
		switch event.Body.Kind {
		case eventKind:
			meta, err := decodeMetadata(event.Body.Data)
			if err != nil {
				return index, err
			}
			part := index.claims[meta.ID]
			part.Events = append(part.Events, event)
			index.claims[meta.ID] = part
		case "verification-start":
			start, err := verification.DecodeStartEvent(event.Body.Data)
			if err != nil {
				return index, err
			}
			index.runs[start.RunID] = append(index.runs[start.RunID], event)
		case "verification-execution":
			result, err := verification.DecodeExecutionEvent(event.Body.Data)
			if err != nil {
				return index, err
			}
			index.runs[result.RunID] = append(index.runs[result.RunID], event)
		}
	}
	return index, nil
}

type inspectionFact struct {
	row         HistoryInspection
	body        Body
	sha         string
	event       history.Event
	observed    *verification.Observed
	committedAt time.Time
}

func inspectOriginalFact(ctx context.Context, store *safeio.Store, index inspectionIndex, id string) (inspectionFact, error) {
	fact := inspectionFact{}
	body, sha, err := readRecord(store, id)
	if err != nil {
		return fact, err
	}
	selected := index.claims[id]
	event, err := committedEvent(selected, body, sha)
	if err != nil {
		return fact, err
	}
	if body.SourcePresent {
		if _, err := readSnapshot(store, body); err != nil {
			return fact, err
		}
	}
	fact.body, fact.sha, fact.event = body, sha, event
	fact.row = HistoryInspection{Kind: body.Kind, Status: body.Status, JournalCommitted: true, CurrentReasonCode: "current-not-requested"}
	if body.Assurance == "observed" {
		// This projection contains every original start/result for this run;
		// duplicates and missing origins remain visible to the domain reader.
		observedJournal := history.Snapshot{Events: index.runs[body.RunID]}
		observed, err := verification.ReadObservedHistoricalFactsSnapshot(ctx, store, store.Path(), body.Actor.OwnerID, body.ExecutionReceipt, observedJournal)
		if err != nil {
			return inspectionFact{}, err
		}
		if observed.ReceiptSHA256 != body.ReceiptSHA256 || observed.OriginSequence != body.OriginSequence || observed.OriginEventID != body.OriginEventID || observed.Body.CommandSHA256 != body.CommandSHA256 || observed.Source.Fingerprint != body.SourceFingerprint || observed.Body.Status != "passed" || observed.OriginSequence >= event.Body.Sequence {
			return inspectionFact{}, errors.New("historical claim contradicts its exact observed execution facts")
		}
		fact.observed = &observed
	}
	if body.Kind == "completion" {
		receipt, exists, err := completion.Read(store, body.Task.ID)
		if err != nil {
			return inspectionFact{}, err
		}
		if exists && receipt.Proof == body.ID {
			if !completion.SameCandidate(receipt, receiptFor(body, event, sha, receipt.CommittedAt)) {
				return inspectionFact{}, errors.New("historical completion receipt binds another candidate")
			}
			if err := completion.ValidateCandidate(ctx, store, receipt, selected); err != nil {
				return inspectionFact{}, err
			}
			if err := alignment.AuditCompletionHandoff(store, receipt); err != nil {
				return inspectionFact{}, err
			}
			fact.row.CompletionCommitted = true
			fact.committedAt = receipt.CommittedAt
		}
	}
	return fact, ctx.Err()
}

func selectedRootPresent(store *safeio.Store) bool {
	pinned, err := store.RootInfo()
	if err != nil {
		return false
	}
	live, err := os.Stat(store.Path())
	return err == nil && os.SameFile(pinned, live)
}

func inspectCurrentFact(ctx context.Context, store *safeio.Store, fact inspectionFact, journal history.Snapshot, now time.Time) HistoryInspection {
	value, body := fact.row, fact.body
	value.CurrentReasonCode = "claim-not-passed"
	if body.Status != "passed" {
		return value
	}
	if body.CreatedAt.After(now) || fact.event.Body.Timestamp.After(now) {
		value.CurrentReasonCode = "claim-after-observation"
		return value
	}
	if body.Kind == "completion" && !value.CompletionCommitted {
		value.CurrentReasonCode = "completion-prepared"
		return value
	}
	if fact.committedAt.After(now) {
		value.CurrentReasonCode = "completion-after-observation"
		return value
	}
	if fact.observed != nil {
		if fact.observed.Body.FinishedAt.After(now) {
			value.CurrentReasonCode = "execution-in-future"
			return value
		}
		if !now.Before(fact.observed.Body.ExpiresAt) {
			value.CurrentReasonCode = "execution-expired"
			return value
		}
	}
	if !selectedRootPresent(store) {
		value.CurrentReasonCode = "selected-root-moved"
		return value
	}
	facts, err := authenticatePlanFactsWithReader(ctx, store, store.Path(), body, journal, now, verification.ReadObservedHistoricalFactsSnapshot)
	if err != nil {
		value.CurrentReasonCode = "claim-current-validation-failed"
		return value
	}
	value.CurrentReasonCode = facts.Reason
	value.CurrentValid = facts.Known && facts.Fresh
	if !selectedRootPresent(store) {
		value.CurrentValid, value.CurrentReasonCode = false, "selected-root-moved"
	}
	return value
}

func inspectHistories(ctx context.Context, store *safeio.Store, ids []string, currentID string, now time.Time, beforeFinal func() error) (map[string]HistoryInspection, error) {
	values := map[string]HistoryInspection{}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if store == nil || now.IsZero() || len(ids) > history.MaxRetainedEvents {
		return nil, errors.New("claim history inspection requires an explicit store, clock and bounded native locators")
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !recordID.MatchString(id) || seen[id] {
			return nil, errors.New("claim history locators are invalid or duplicate")
		}
		seen[id] = true
	}
	if currentID != "" && !seen[currentID] {
		return nil, errors.New("current claim must belong to the explicitly selected history records")
	}
	if len(ids) == 0 {
		return values, nil
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	defer release()
	validateMarker := func() error {
		raw, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		return stateformat.Validate(raw, store)
	}
	if err := validateMarker(); err != nil {
		return nil, err
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return nil, err
	}
	index, err := indexInspectionHistory(ctx, journal)
	if err != nil {
		return nil, err
	}
	facts := map[string]inspectionFact{}
	for _, id := range ids {
		fact, err := inspectOriginalFact(ctx, store, index, id)
		if err != nil {
			return nil, err
		}
		facts[id], values[id] = fact, fact.row
	}
	if currentID != "" {
		values[currentID] = inspectCurrentFact(ctx, store, facts[currentID], journal, now)
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return nil, err
		}
	}
	final, err := history.ReadRetained(ctx, store)
	if err != nil {
		return nil, err
	}
	finalIndex, err := indexInspectionHistory(ctx, final)
	if err != nil {
		return nil, err
	}
	// Reauthenticate immutable originals after the potentially slow source
	// observation. Facts changed by tampering must not become historical wins.
	ordered := append([]string{}, ids...)
	sort.Strings(ordered)
	for _, id := range ordered {
		last, err := inspectOriginalFact(ctx, store, finalIndex, id)
		if err != nil {
			return nil, err
		}
		first := facts[id]
		if last.sha != first.sha || last.event.SHA256 != first.event.SHA256 || last.row.CompletionCommitted != first.row.CompletionCommitted || !last.committedAt.Equal(first.committedAt) {
			return nil, errors.New("claim history changed during observation")
		}
	}
	if currentID != "" && values[currentID].CurrentValid {
		fact := facts[currentID]
		invalidate := func() {
			value := values[currentID]
			value.CurrentValid, value.CurrentReasonCode = false, "claim-current-validation-failed"
			values[currentID] = value
		}
		if err := laterFailures(ctx, store, final, fact.body, fact.event.Body.Sequence); err != nil {
			invalidate()
		}
		if fact.body.Kind == "completion" {
			if _, err := validateCompletionAuthority(ctx, store, fact.body, fact.event, fact.sha, final, now); err != nil {
				invalidate()
			}
		} else {
			current, err := alignment.BindClaim(ctx, store, fact.body.Task.ID, fact.body.Actor, fact.body.Task.AttemptID, now)
			if err != nil || !fact.body.Task.SameAuthority(current) {
				invalidate()
			}
		}
		if !selectedRootPresent(store) {
			value := values[currentID]
			value.CurrentValid, value.CurrentReasonCode = false, "selected-root-moved"
			values[currentID] = value
		}
		// Reuse receipt time/result validation with the caller's sole clock.
		if fact.observed != nil {
			raw, err := store.ReadFile(fact.body.ExecutionReceipt, strictjson.MaxBytes)
			if err != nil {
				return nil, err
			}
			if _, err := evidence.Validate(raw, evidence.Context{RootFingerprint: store.Fingerprint(), OwnerID: fact.body.Actor.OwnerID, SourceFingerprint: fact.body.SourceFingerprint, Now: now}); err != nil {
				invalidate()
			}
		}
	}
	if err := validateMarker(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

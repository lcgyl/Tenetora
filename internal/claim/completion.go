package claim

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

func completionBinding(body Body) completion.Binding {
	return completion.Binding{RootFingerprint: body.RootFingerprint, ID: body.Task.ID, OwnerID: body.Actor.OwnerID, ConversationID: body.Actor.ConversationID, ContinuityID: body.Actor.ContinuityID, Tool: body.Actor.Tool, GoalFingerprint: body.Task.GoalFingerprint, HandoffSHA256: body.Task.HandoffSHA256}
}

func receiptFor(body Body, event history.Event, sha string, now time.Time) completion.Receipt {
	return completion.Receipt{Proof: body.ID, CandidateEventID: event.Body.EventID, CandidateSequence: event.Body.Sequence, CandidateSHA256: sha, Binding: completionBinding(body), CommittedAt: now}
}

func completedResult(body Body, event history.Event, warnings []string) Result {
	result := resultFor(body, event.Body.Sequence)
	result.Status, result.ClaimProof, result.CompletionCommitted = "pass", body.ID, true
	result.Warnings = append([]string{}, warnings...)
	return result
}

// A committed goal remains committed even if postcommit artifact integrity
// fails. Keep its exact ID/fact, but do not return a fresh usable proof.
func completedResultWithLogFence(ctx context.Context, store *safeio.Store, body Body, event history.Event, warnings []string) (Result, error) {
	result := completedResult(body, event, warnings)
	if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
		result.Status = "error"
		result.ClaimProof = ""
		result.Warnings = append(result.Warnings, "completion-committed-log-evidence-unavailable")
		return result, err
	}
	return result, nil
}

func validateCompletionAuthority(ctx context.Context, store *safeio.Store, body Body, event history.Event, sha string, journal history.Snapshot, now time.Time) (completion.Receipt, error) {
	receipt, exists, err := completion.Read(store, body.Task.ID)
	if err != nil {
		return completion.Receipt{}, err
	}
	if !exists {
		return completion.Receipt{}, errors.New("completion is only prepared; its immutable commit is missing")
	}
	if !completion.SameCandidate(receipt, receiptFor(body, event, sha, receipt.CommittedAt)) || receipt.CommittedAt.After(now) {
		return completion.Receipt{}, errors.New("completion receipt binds a different candidate, identity or clock")
	}
	if err := completion.ValidateCandidate(ctx, store, receipt, journal); err != nil {
		return completion.Receipt{}, err
	}
	if err := alignment.AuditCompletionHandoff(store, receipt); err != nil {
		return completion.Receipt{}, err
	}
	return receipt, nil
}

func matchingPending(ctx context.Context, store *safeio.Store, journal history.Snapshot, wanted Body) (Body, history.Event, string, bool) {
	for index := len(journal.Events) - 1; index >= 0; index-- {
		event := journal.Events[index]
		if event.Body.Kind != eventKind || event.Body.OwnerID != wanted.Actor.OwnerID || event.Body.SessionID != wanted.Actor.HostSessionID {
			continue
		}
		meta, err := decodeMetadata(event.Body.Data)
		if err != nil {
			return Body{}, history.Event{}, "", false
		}
		body, sha, err := readRecord(store, meta.ID)
		if err != nil || sha != meta.SHA256 {
			return Body{}, history.Event{}, "", false
		}
		if body.Task.ID != wanted.Task.ID || body.Actor != wanted.Actor {
			continue
		}
		if body.Kind != "completion" {
			return Body{}, history.Event{}, "", false
		}
		compared := body
		compared.ID = wanted.ID
		compared.CreatedAt = wanted.CreatedAt
		if string(marshal(compared)) != string(marshal(wanted)) {
			return Body{}, history.Event{}, "", false
		}
		if _, exists, err := completion.Read(store, body.Task.ID); err != nil || exists {
			return Body{}, history.Event{}, "", false
		}
		if _, err := committedEvent(journal, body, sha); err != nil {
			return Body{}, history.Event{}, "", false
		}
		if err := laterFailures(ctx, store, journal, body, event.Body.Sequence); err != nil {
			return Body{}, history.Event{}, "", false
		}
		return body, event, sha, true
	}
	return Body{}, history.Event{}, "", false
}

func validatePreparedSnapshot(ctx context.Context, store *safeio.Store, root string, body Body, event history.Event, sha string, journal history.Snapshot) error {
	if body.Kind != "completion" {
		return errors.New("partial evidence cannot become completion")
	}
	if _, err := committedEvent(journal, body, sha); err != nil {
		return err
	}
	captured, err := readSnapshot(store, body)
	if err != nil {
		return err
	}
	current, err := source.CaptureWorktree(root, body.Scope, captured.KnownPaths())
	if err != nil || current.Fingerprint != body.SourceFingerprint {
		return errors.New("verified completion source changed before commit")
	}
	if body.Assurance == "observed" {
		observed, err := verificationOriginSnapshot(ctx, store, root, Request{Actor: body.Actor, ExecutionReceipt: body.ExecutionReceipt, Scope: body.Scope}, journal)
		if err != nil || observed.OriginSequence != body.OriginSequence || observed.OriginEventID != body.OriginEventID || observed.ReceiptSHA256 != body.ReceiptSHA256 || observed.Body.CommandSHA256 != body.CommandSHA256 {
			return errors.New("completion observed execution changed or is superseded")
		}
	}
	if err := laterFailures(ctx, store, journal, body, event.Body.Sequence); err != nil {
		return err
	}
	return validateSelectedExecutionLogs(ctx, store, body)
}

func completePreparedLocked(ctx context.Context, store *safeio.Store, root string, body Body, event history.Event, sha string, now time.Time, hooks publicationHooks) (Result, error) {
	result := resultFor(body, event.Body.Sequence)
	if hooks.AfterCandidate != nil {
		if err := hooks.AfterCandidate(); err != nil {
			return result, err
		}
	}
	projection, err := alignment.CommitCompletion(ctx, store, body.Task.ID, body.Actor, body.ID, now, func(session alignment.Session, handoff alignment.Handoff) (completion.Receipt, error) {
		var committed completion.Receipt
		err := history.WithRetained(ctx, store, func(journal history.Snapshot) error {
			if hooks.BeforeCommit != nil {
				if err := hooks.BeforeCommit(); err != nil {
					return err
				}
			}
			if session.GoalFingerprint != body.Task.GoalFingerprint || session.HandoffSHA256 != body.Task.HandoffSHA256 || handoff.Confirmation.Assurance != "recorded-user-assertion" {
				return errors.New("completion goal or audited handoff changed")
			}
			if body.Task.AttemptID != "" {
				matched := false
				for _, attempt := range session.ExecutionAttempts {
					matched = matched || attempt.ID == body.Task.AttemptID && attempt.OwnerID == body.Actor.OwnerID && attempt.ContinuityID == body.Actor.ContinuityID && attempt.Status == "completed"
				}
				if !matched {
					return errors.New("completion attempt is not completed and owned")
				}
			}
			if err := validatePreparedSnapshot(ctx, store, root, body, event, sha, journal); err != nil {
				return err
			}
			if err := alignment.AuditPreparedHandoff(store, session, body.Task.HandoffSHA256); err != nil {
				return err
			}
			at := time.Now().UTC()
			if at.Before(body.CreatedAt) || at.Before(event.Body.Timestamp) {
				return errors.New("completion clock moved before its preparation")
			}
			life := alignment.EffectiveLifecycle(session, at)
			if life != "open" && (life != "completed" || session.Lifecycle.CompletionProof != body.ID) {
				return errors.New("completion goal expired or closed before commit")
			}
			wanted := receiptFor(body, event, sha, at)
			if existing, exists, err := completion.Read(store, body.Task.ID); err != nil {
				return err
			} else if exists {
				if !completion.SameCandidate(existing, wanted) {
					return errors.New("goal already has another immutable completion")
				}
				if err := completion.ValidateCandidate(ctx, store, existing, journal); err != nil {
					return err
				}
				if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
					return err
				}
				committed = existing
			} else {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
					return err
				}
				if err := completion.Publish(store, wanted); err != nil {
					existing, exists, readErr := completion.Read(store, body.Task.ID)
					if readErr != nil || !exists || !completion.SameCandidate(existing, wanted) {
						return err
					}
					result.Warnings = append(result.Warnings, "completion-commit-published-cleanup-reported-error")
					committed = existing
				} else {
					committed = wanted
				}
			}
			if hooks.AfterReceipt != nil {
				return hooks.AfterReceipt()
			}
			return nil
		})
		return committed, err
	})
	if err != nil {
		// The immutable commit may already exist even when postcommit work
		// failed. Preserve the exact proof and classify its visible authority.
		receipt, exists, readErr := completion.Read(store, body.Task.ID)
		if projection.Receipt.Proof == body.ID && readErr == nil && exists && completion.SameCandidate(receipt, projection.Receipt) && completion.SameCandidate(receipt, receiptFor(body, event, sha, receipt.CommittedAt)) {
			return completedResultWithLogFence(ctx, store, body, event, []string{"completion-committed-routing-projection-pending"})
		}
		return result, err
	}
	return completedResultWithLogFence(ctx, store, body, event, append(result.Warnings, projection.Warnings...))
}

func resumeCompletionLocked(ctx context.Context, store *safeio.Store, root string, request Request, now time.Time, hooks publicationHooks) (Result, error) {
	if request.Kind != "completion" || request.AlignmentID == "" {
		return Result{}, errors.New("completion recovery requires its explicit task ID and kind")
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return Result{}, err
	}
	id := request.ID
	receipt, exists, err := completion.Read(store, request.AlignmentID)
	if err != nil {
		return Result{}, err
	}
	if exists {
		if id != "" && id != receipt.Proof {
			return Result{}, errors.New("recovery proof differs from committed goal")
		}
		id = receipt.Proof
	} else if id == "" {
		id, err = latestID(store, journal, CheckRequest{Actor: request.Actor, AlignmentID: request.AlignmentID, Kind: "completion"})
		if err != nil {
			return Result{}, err
		}
	}
	body, sha, err := readRecord(store, id)
	if err != nil {
		return Result{}, err
	}
	if body.Kind != "completion" || body.Actor != request.Actor || body.Task.ID != request.AlignmentID {
		return Result{}, errors.New("recovery candidate identity or kind changed")
	}
	if request.AttemptID != "" && request.AttemptID != body.Task.AttemptID {
		return Result{}, errors.New("recovery must keep the same explicit execution attempt")
	}
	if request.Provider != "" && request.Provider != body.Provider || request.Model != "" && request.Model != body.Model {
		return Result{}, errors.New("recovery must keep the original declared execution metadata")
	}
	if err := expectedCommand(body, request.Command, request.ExpectedArgv); err != nil {
		return Result{}, err
	}
	if request.ExecutionReceipt != "" && request.ExecutionReceipt != body.ExecutionReceipt {
		return Result{}, errors.New("recovery must keep the same observed execution")
	}
	event, err := committedEvent(journal, body, sha)
	if err != nil {
		return Result{}, err
	}
	if exists {
		checked, err := checkLocked(ctx, store, root, CheckRequest{Actor: request.Actor, ID: id, AlignmentID: request.AlignmentID, Kind: "completion", Command: request.Command, ExpectedArgv: request.ExpectedArgv}, now)
		if err != nil {
			return Result{}, err
		}
		warnings, err := alignment.ReconcileCompletion(ctx, store, receipt)
		if err != nil {
			return Result{}, err
		}
		checked.Warnings = append(checked.Warnings, warnings...)
		if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
			return Result{}, err
		}
		return checked, nil
	}
	return completePreparedLocked(ctx, store, root, body, event, sha, now, hooks)
}

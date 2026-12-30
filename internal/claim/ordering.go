package claim

import (
	"context"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/evidence"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/runlog"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

func scopeIntersects(left, right []string) bool {
	if len(left) == 0 || len(right) == 0 {
		return true
	}
	for _, a := range left {
		for _, b := range right {
			if a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") {
				return true
			}
		}
	}
	return false
}

func scopeCovers(covering, requested []string) bool {
	if len(covering) == 0 {
		return true
	}
	if len(requested) == 0 {
		return false
	}
	for _, path := range requested {
		found := false
		for _, scope := range covering {
			found = found || path == scope || strings.HasPrefix(path, scope+"/")
		}
		if !found {
			return false
		}
	}
	return true
}

func verificationOrigin(ctx context.Context, store *safeio.Store, root string, request Request, journal history.Snapshot) (verification.Observed, error) {
	observed, err := verification.ReadObserved(ctx, root, request.Actor.OwnerID, request.ExecutionReceipt)
	if err != nil {
		return verification.Observed{}, err
	}
	return validateObservedOrigin(ctx, store, request, journal, observed)
}

func verificationOriginSnapshot(ctx context.Context, store *safeio.Store, root string, request Request, journal history.Snapshot) (verification.Observed, error) {
	observed, err := verification.ReadObservedSnapshot(ctx, store, root, request.Actor.OwnerID, request.ExecutionReceipt, journal)
	if err != nil {
		return verification.Observed{}, err
	}
	return validateObservedOrigin(ctx, store, request, journal, observed)
}

func validateObservedOrigin(ctx context.Context, store *safeio.Store, request Request, journal history.Snapshot, observed verification.Observed) (verification.Observed, error) {
	if request.Scope != nil {
		scopes, err := source.NormalizeContentScope(request.Scope)
		if err != nil || string(marshal(scopes)) != string(marshal(observed.Source.Scope)) {
			return verification.Observed{}, errors.New("observed receipt does not cover the exact requested scope")
		}
	}
	if request.ExpectedArgv != nil {
		expected, err := evidence.CommandDigest(request.ExpectedArgv)
		if err != nil || expected != observed.Body.CommandSHA256 {
			return verification.Observed{}, errors.New("observed receipt command argument vector mismatch")
		}
	}
	// The snapshot passed by the caller can predate the receipt read. Require
	// that its exact origin was already retained, then apply original ordering.
	found := false
	for _, event := range journal.Events {
		found = found || event.Body.Sequence == observed.OriginSequence && event.Body.EventID == observed.OriginEventID
	}
	if !found {
		return verification.Observed{}, errors.New("observed origin is absent from retained claim history")
	}
	selected := Body{ID: "", Scope: observed.Source.Scope, Assurance: "observed", OriginSequence: observed.OriginSequence}
	if err := laterFailures(ctx, store, journal, selected, observed.OriginSequence); err != nil {
		return verification.Observed{}, err
	}
	return observed, nil
}

type verificationStart = verification.StartEvent
type verificationResult = verification.ExecutionEvent

func laterFailures(ctx context.Context, store *safeio.Store, journal history.Snapshot, selected Body, claimSequence uint64) error {
	threshold := claimSequence
	if selected.Assurance == "observed" {
		threshold = selected.OriginSequence
		if threshold == 0 || threshold > claimSequence {
			return errors.New("claim observed origin ordering is invalid")
		}
	}
	starts := map[string]history.Event{}
	results := map[string]history.Event{}
	for _, event := range journal.Events {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch event.Body.Kind {
		case "verification-start":
			start, err := verification.DecodeStartEvent(event.Body.Data)
			if err != nil {
				return err
			}
			if _, duplicate := starts[start.RunID]; duplicate {
				return errors.New("conflicting observed execution starts")
			}
			starts[start.RunID] = event
		case "verification-execution":
			result, err := verification.DecodeExecutionEvent(event.Body.Data)
			if err != nil {
				return err
			}
			if _, duplicate := results[result.RunID]; duplicate {
				return errors.New("conflicting observed execution results")
			}
			results[result.RunID] = event
		case eventKind:
			if event.Body.Sequence <= threshold {
				continue
			}
			meta, err := decodeMetadata(event.Body.Data)
			if err != nil {
				return err
			}
			if meta.ID == selected.ID {
				continue
			}
			body, sha, err := readRecord(store, meta.ID)
			if err != nil || sha != meta.SHA256 || body.Actor.OwnerID != event.Body.OwnerID || body.Actor.HostSessionID != event.Body.SessionID {
				return errors.New("newer committed claim artifact is missing, changed or foreign to its journal event")
			}
			if body.Status != "passed" && scopeIntersects(selected.Scope, body.Scope) {
				return errors.New("a newer overlapping failed or blocked claim supersedes this evidence")
			}
		}
	}
	for id, start := range starts {
		if err := ctx.Err(); err != nil {
			return err
		}
		resultEvent, closed := results[id]
		if start.Body.Sequence <= threshold && (!closed || resultEvent.Body.Sequence <= threshold) {
			continue
		}
		startData, err := verification.DecodeStartEvent(start.Body.Data)
		if err != nil {
			return err
		}
		captured, err := verification.ReadStartSource(ctx, store, startData)
		if err != nil {
			return err
		}
		intersects := scopeIntersects(selected.Scope, captured.Scope)
		if !closed {
			if intersects {
				return errors.New("a newer verification is pending")
			}
			continue
		}
		if resultEvent.Body.Sequence <= start.Body.Sequence || resultEvent.Body.OwnerID != start.Body.OwnerID {
			return errors.New("a newer verification is pending or has a conflicting result")
		}
		resultData, err := verification.DecodeExecutionEvent(resultEvent.Body.Data)
		if err != nil {
			return err
		}
		if string(marshal(startData.Scope)) != string(marshal(resultData.Scope)) {
			return errors.New("later execution start/result scopes disagree")
		}
		// A pass-looking event alone cannot clear a pending obligation.
		raw, err := store.ReadFile(stateformat.Directory+"/verification-runs/"+id+"/receipt.json", strictjson.MaxBytes)
		if err != nil || hash(raw) != resultData.Receipt {
			return errors.New("later execution closure lacks its exact immutable receipt")
		}
		body, err := evidence.Decode(raw)
		if err != nil || body.RootFingerprint != store.Fingerprint() || body.OwnerID != start.Body.OwnerID || body.RunID != id || body.CommandSHA256 != startData.Command || body.SourceSnapshotSHA256 != startData.Source || body.SourceFingerprint != captured.Fingerprint || body.ExitCode != resultData.Exit || body.Status != resultData.Status {
			return errors.New("later execution closure contradicts its observed receipt")
		}
		if err := runlog.ValidateFiles(ctx, store, body.RunID, body.Logs); err != nil {
			return err
		}
		if intersects && body.Status != "passed" {
			return errors.New("a newer observed verification failure supersedes this claim")
		}
	}
	for id, result := range results {
		if result.Body.Sequence > threshold {
			if _, ok := starts[id]; !ok {
				return errors.New("later execution result has no matching start")
			}
		}
	}
	return nil
}

// validateSelectedExecutionLogs is the terminal artifact fence for a selected
// observed claim. Call it after source/authority/history work and before a
// new immutable completion commit; declarations have no observed log claim.
func validateSelectedExecutionLogs(ctx context.Context, store *safeio.Store, selected Body) error {
	if selected.Assurance != "observed" {
		return ctx.Err()
	}
	raw, err := store.ReadFile(selected.ExecutionReceipt, strictjson.MaxBytes)
	if err != nil || hash(raw) != selected.ReceiptSHA256 {
		return errors.New("selected execution receipt changed at terminal log boundary")
	}
	body, err := evidence.Decode(raw)
	if err != nil || body.RunID != selected.RunID || body.RootFingerprint != store.Fingerprint() || body.OwnerID != selected.Actor.OwnerID {
		return errors.New("selected execution log identity changed")
	}
	return runlog.ValidateFiles(ctx, store, body.RunID, body.Logs)
}

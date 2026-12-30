package claim

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/completion"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/verification"
)

// planFacts never returns a claim proof. It authenticates original facts and
// exposes current per-path differences for an advisory plan; proof consumers
// continue using Check and complete observed-scope/index validation.
type planFacts struct {
	Body            Body
	Before, Current source.ContentSnapshot
	Changed         []string
	Known           bool
	Reason          string
	Fresh           bool
}

func authenticatePlanFacts(ctx context.Context, store *safeio.Store, root string, body Body, journal history.Snapshot, now time.Time) (planFacts, error) {
	return authenticatePlanFactsWithReader(ctx, store, root, body, journal, now, verification.ReadObservedFactsSnapshot)
}

type observedFactsReader func(context.Context, *safeio.Store, string, string, string, history.Snapshot) (verification.Observed, error)

// The default planner keeps its original reader semantics. A historical audit
// supplies the same domain's time-independent facts reader and separately
// checks receipt eligibility against its one explicitly selected clock.
func authenticatePlanFactsWithReader(ctx context.Context, store *safeio.Store, root string, body Body, journal history.Snapshot, now time.Time, readObserved observedFactsReader) (planFacts, error) {
	value := planFacts{Body: body, Changed: []string{}, Reason: "evidence-unavailable"}
	if body.Status != "passed" || body.CreatedAt.After(now) {
		value.Reason = "latest-claim-not-passed"
		return value, nil
	}
	rawBody, sha, err := readRecord(store, body.ID)
	if err != nil || !reflect.DeepEqual(rawBody, body) {
		return value, errors.New("plan claim artifact changed")
	}
	event, err := committedEvent(journal, body, sha)
	if err != nil {
		return value, err
	}
	validateAuthority := func() error {
		if body.Kind == "completion" {
			_, err := validateCompletionAuthority(ctx, store, body, event, sha, journal, now)
			return err
		}
		current, err := alignment.BindClaim(ctx, store, body.Task.ID, body.Actor, body.Task.AttemptID, now)
		if err != nil || !body.Task.SameAuthority(current) {
			return errors.New("plan claim task authority changed")
		}
		return nil
	}
	if err := validateAuthority(); err != nil {
		return value, err
	}
	before, err := readSnapshot(store, body)
	if err != nil {
		return value, err
	}
	if body.Assurance == "observed" {
		observed, err := readObserved(ctx, store, root, body.Actor.OwnerID, body.ExecutionReceipt, journal)
		if err != nil || observed.ReceiptSHA256 != body.ReceiptSHA256 || observed.OriginSequence != body.OriginSequence || observed.OriginEventID != body.OriginEventID || observed.Body.CommandSHA256 != body.CommandSHA256 || observed.Source.Fingerprint != body.SourceFingerprint {
			return value, errors.New("plan observed execution facts are invalid")
		}
	}
	if err := laterFailures(ctx, store, journal, body, event.Body.Sequence); err != nil {
		return value, err
	}
	current, err := source.CaptureWorktreeContext(ctx, root, body.Scope, before.KnownPaths())
	if err != nil {
		return value, err
	}
	paths := map[string]bool{}
	for path := range before.Entries {
		paths[path] = true
	}
	for path := range current.Entries {
		paths[path] = true
	}
	for path := range paths {
		left, leftOK := before.Entries[path]
		right, rightOK := current.Entries[path]
		if !leftOK {
			left = source.ContentEntry{Kind: "missing"}
		}
		if !rightOK {
			right = source.ContentEntry{Kind: "missing"}
		}
		if left != right {
			value.Changed = append(value.Changed, path)
		}
	}
	sort.Strings(value.Changed)
	if err := validateAuthority(); err != nil {
		return value, err
	}
	if err := validateSelectedExecutionLogs(ctx, store, body); err != nil {
		return value, err
	}
	value.Before, value.Current, value.Known = before, current, true
	value.Fresh = before.Fingerprint == current.Fingerprint
	value.Reason = "verified-content-unchanged"
	if !value.Fresh {
		value.Reason = "verified-content-changed"
	}
	return value, ctx.Err()
}

func planningClaims(ctx context.Context, store *safeio.Store, journal history.Snapshot) ([]Body, bool, bool, error) {
	values := []Body{}
	hasRoot, hasScoped := false, false
	seen := map[string]bool{}
	for index := len(journal.Events) - 1; index >= 0; index-- {
		if err := ctx.Err(); err != nil {
			return nil, false, false, err
		}
		event := journal.Events[index]
		if event.Body.Kind != eventKind {
			continue
		}
		meta, err := decodeMetadata(event.Body.Data)
		if err != nil {
			return nil, false, false, err
		}
		body, sha, err := readRecord(store, meta.ID)
		if err != nil || sha != meta.SHA256 || body.Actor.OwnerID != event.Body.OwnerID || body.Actor.HostSessionID != event.Body.SessionID || seen[body.ID] {
			return nil, false, false, errors.New("plan retained claim is missing, duplicate or inconsistent")
		}
		seen[body.ID] = true
		if body.Kind == "completion" {
			committed, exists, err := completion.Read(store, body.Task.ID)
			if err != nil {
				return nil, false, false, err
			}
			if !exists || committed.Proof != body.ID {
				continue
			}
		}
		if body.Status == "passed" {
			if len(body.Scope) == 0 {
				hasRoot = true
			} else {
				hasScoped = true
			}
		}
		values = append(values, body)
	}
	return values, hasRoot, hasScoped, nil
}

func latestPlanningClaim(values []Body, scope []string) *Body {
	for index := range values {
		if scopeCovers(values[index].Scope, scope) {
			return &values[index]
		}
	}
	return nil
}

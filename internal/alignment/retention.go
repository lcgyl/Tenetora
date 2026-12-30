package alignment

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const HistoryLimit = 128
const HistoryLease = 90 * 24 * time.Hour

var recoveryEntry = lazypattern.New(`^\.tenetora-remove-[0-9a-f]{32}(?:\.receipt\.json)?$`)
var transientWrite = lazypattern.New(`^\.tenetora-write-[0-9a-f]{32}$`)
var errRecoveryRequired = errors.New("interrupted retention cleanup requires recovery; run tenetora alignment --sweep --apply")

type retentionItem struct {
	path, digest, kind, id string
	at                     time.Time
	handoff                string
}
type retainedHandoff struct {
	item    retentionItem
	binding handoffBinding
}

type RetentionResult struct {
	Status            string   `json:"status"`
	ProtectedSessions int      `json:"protected_sessions"`
	Planned           []string `json:"planned_removals"`
	Removed           int      `json:"removed_files"`
	Recovered         int      `json:"recovered_removals"`
}

func retentionEntries(store *safeio.Store, path string) ([]fs.DirEntry, error) {
	entries, err := store.ReadDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return []fs.DirEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(entries) > 2048 {
		return nil, errors.New("alignment retention input exceeds supported bound")
	}
	for _, entry := range entries {
		if recoveryEntry.MatchString(entry.Name()) {
			return nil, errRecoveryRequired
		}
	}
	return entries, nil
}

func retainedBytes(store *safeio.Store, path string, total *int) ([]byte, error) {
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if err != nil {
		return nil, err
	}
	*total += len(raw)
	if *total > 256*1024*1024 {
		return nil, errors.New("alignment retention byte bound exceeded; existing data preserved")
	}
	return raw, nil
}

func inspectHandoffs(ctx context.Context, store *safeio.Store, total *int) (map[string]retainedHandoff, error) {
	entries, err := retentionEntries(store, Directory+"/handoffs")
	if err != nil {
		return nil, err
	}
	result := map[string]retainedHandoff{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if transientWrite.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		digest := strings.TrimSuffix(entry.Name(), ".json")
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") || !digestPattern.MatchString(digest) {
			return nil, errors.New("unknown or redirected handoff resource; preserved")
		}
		path := Directory + "/handoffs/" + entry.Name()
		raw, err := retainedBytes(store, path, total)
		if err != nil {
			return nil, err
		}
		var envelope map[string]json.RawMessage
		if err := strictjson.Decode(raw, &envelope); err != nil {
			return nil, err
		}
		var body map[string]json.RawMessage
		if err := strictjson.Decode(envelope["body"], &body); err != nil {
			return nil, err
		}
		var frozen map[string]json.RawMessage
		if err := strictjson.Decode(body["frozen_session"], &frozen); err != nil {
			return nil, err
		}
		var id string
		json.Unmarshal(frozen["session_id"], &id)
		value, err := decodeHandoff(raw, store.Fingerprint(), id, digest)
		if err != nil {
			return nil, err
		}
		result[digest] = retainedHandoff{item: retentionItem{path: path, digest: rawDigest(raw), kind: "handoff", id: id, at: value.Confirmation.AuthorizedAt}, binding: bindingOf(value)}
	}
	return result, nil
}

func older(a, b retentionItem) bool {
	if a.at.Equal(b.at) {
		return a.path < b.path
	}
	return a.at.Before(b.at)
}

func routeRetentionItems(ctx context.Context, store *safeio.Store, now time.Time, keep string, total *int) ([]retentionItem, error) {
	entries, err := retentionEntries(store, Directory+"/routes")
	if err != nil {
		return nil, err
	}
	groups := map[string][]retentionItem{}
	remove := []retentionItem{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if transientWrite.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		key := strings.TrimSuffix(entry.Name(), ".json")
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") || !digestPattern.MatchString(key) {
			return nil, errors.New("unknown or redirected route resource; preserved")
		}
		path := Directory + "/routes/" + entry.Name()
		raw, err := retainedBytes(store, path, total)
		if err != nil {
			return nil, err
		}
		var envelope map[string]json.RawMessage
		if err := strictjson.Decode(raw, &envelope); err != nil {
			return nil, err
		}
		var body map[string]json.RawMessage
		if err := strictjson.Decode(envelope["body"], &body); err != nil {
			return nil, err
		}
		var actor Identity
		if err := strictjson.Decode(body["host_identity"], &actor); err != nil {
			return nil, err
		}
		actor, err = routeIdentity(actor)
		if err != nil {
			return nil, err
		}
		if routePath(actor) != path {
			return nil, errors.New("route ownership locator mismatch; preserved")
		}
		request, err := decodeRoute(raw, store.Fingerprint(), actor, now)
		if err != nil && !errors.Is(err, ErrRouteExpired) {
			return nil, err
		}
		item := retentionItem{path: path, digest: rawDigest(raw), kind: "route", at: request.CreatedAt}
		if errors.Is(err, ErrRouteExpired) {
			if path != keep {
				remove = append(remove, item)
			}
			continue
		}
		groups[actor.Tool] = append(groups[actor.Tool], item)
	}
	for _, items := range groups {
		sort.Slice(items, func(i, j int) bool { return older(items[i], items[j]) })
		excess := len(items) - 32
		for _, item := range items {
			if excess <= 0 {
				break
			}
			if item.path == keep {
				continue
			}
			remove = append(remove, item)
			excess--
		}
	}
	sort.Slice(remove, func(i, j int) bool { return older(remove[i], remove[j]) })
	return remove, nil
}

func retentionPlan(ctx context.Context, store *safeio.Store, now time.Time) ([]retentionItem, int, error) {
	total := 0
	transferPins, err := TransferRetentionPins(ctx, store, now)
	if err != nil {
		return nil, 0, err
	}
	handoffs, err := inspectHandoffs(ctx, store, &total)
	if err != nil {
		return nil, 0, err
	}
	entries, err := retentionEntries(store, Directory+"/sessions")
	if err != nil {
		return nil, 0, err
	}
	terminal := []retentionItem{}
	protected := 0
	references := map[string]int{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, protected, err
		}
		if transientWrite.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") || !safeOpaque(id, idPattern.Compiled()) {
			return nil, protected, errors.New("unknown or redirected alignment session; preserved")
		}
		path, _ := path(id)
		raw, err := retainedBytes(store, path, &total)
		if err != nil {
			return nil, protected, err
		}
		value, err := decode(raw, store.Fingerprint(), id)
		if err != nil {
			return nil, protected, err
		}
		value, err = projectCompletion(ctx, store, value)
		if err != nil {
			return nil, protected, err
		}
		status, actionable := value.EffectiveStatus(now)
		life := EffectiveLifecycle(value, now)
		if confirmed(value.Status) {
			handoff, ok := handoffs[value.HandoffSHA256]
			if !ok || !handoff.binding.matches(value) {
				return nil, protected, errors.New("alignment handoff is missing or inconsistent; preserved")
			}
			references[value.HandoffSHA256]++
		}
		if active(status) || actionable || life == "open" || transferPins.Sessions[id] {
			protected++
			continue
		}
		at := value.UpdatedAt
		if status == "expired" {
			at = value.ExpiresAt
		}
		if confirmed(value.Status) {
			at = value.Lifecycle.ClosedAt
			if value.Lifecycle.Status == "open" {
				at = value.Lifecycle.LastActivityAt.Add(OpenGoalLease)
			}
		}
		if at.IsZero() || at.After(now) {
			return nil, protected, errors.New("alignment terminal timestamp is invalid; preserved")
		}
		terminal = append(terminal, retentionItem{path: path, digest: rawDigest(raw), kind: "session", id: id, at: at, handoff: value.HandoffSHA256})
	}
	sort.Slice(terminal, func(i, j int) bool { return older(terminal[i], terminal[j]) })
	remove := []retentionItem{}
	selected := map[string]bool{}
	remaining := len(terminal)
	for _, item := range terminal {
		if !item.at.Before(now.Add(-HistoryLease)) && remaining <= HistoryLimit {
			continue
		}
		remove = append(remove, item)
		selected[item.id] = true
		if item.handoff != "" {
			references[item.handoff]--
		}
		remaining--
	}
	pointer, err := readCurrentContext(ctx, store)
	if err != nil {
		return nil, protected, err
	}
	if pointer.Revision != 0 && selected[pointer.ID] {
		raw, err := retainedBytes(store, currentPath, &total)
		if err != nil {
			return nil, protected, err
		}
		remove = append([]retentionItem{{path: currentPath, digest: rawDigest(raw), kind: "current"}}, remove...)
	}
	orphans := []retentionItem{}
	for digest, value := range handoffs {
		if references[digest] == 0 && !transferPins.Handoffs[digest] {
			orphans = append(orphans, value.item)
		}
	}
	sort.Slice(orphans, func(i, j int) bool { return older(orphans[i], orphans[j]) })
	remove = append(remove, orphans...)
	routes, err := routeRetentionItems(ctx, store, now, "", &total)
	if err != nil {
		return nil, protected, err
	}
	remove = append(remove, routes...)
	transfers, err := transferRetentionItems(ctx, store, now)
	if err != nil {
		return nil, protected, err
	}
	remove = append(remove, transfers...)
	return remove, protected, nil
}

// Sweep is bounded maintenance for the new Go namespace only. Queries may
// preview a plan; applying first recovers interrupted known removals, validates
// all authorities, then removes exact content versions in dependency order.
func Sweep(ctx context.Context, store *safeio.Store, now time.Time, apply bool) (RetentionResult, error) {
	return sweep(ctx, store, now, apply, nil)
}

func sweep(ctx context.Context, store *safeio.Store, now time.Time, apply bool, beforeRemove func(string) error) (RetentionResult, error) {
	result := RetentionResult{Status: "checked", Planned: []string{}}
	if now.IsZero() {
		return result, errors.New("retention requires an observed current time")
	}
	if _, err := store.EntryKind(Directory); errors.Is(err, fs.ErrNotExist) {
		return result, nil
	} else if err != nil {
		return result, err
	}
	if _, err := store.EntryKind(lockPath); err != nil {
		return result, errors.New("Go alignment state has no valid writer lock; preserved")
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return result, err
	}
	defer release()
	if apply {
		if err := recoverPublications(ctx, store); err != nil {
			result.Status = "partial"
			return result, err
		}
		for _, parent := range []string{Directory, Directory + "/sessions", Directory + "/handoffs", Directory + "/routes", TransferDirectory} {
			count, err := store.RecoverRemovals(ctx, parent)
			result.Recovered += count
			if err != nil {
				result.Status = "partial"
				return result, err
			}
		}
	}
	items, protected, err := retentionPlan(ctx, store, now)
	result.ProtectedSessions = protected
	if err != nil {
		result.Status = "blocked"
		return result, err
	}
	for _, item := range items {
		result.Planned = append(result.Planned, item.path)
	}
	if !apply {
		return result, nil
	}
	for _, item := range items {
		if beforeRemove != nil {
			if err := beforeRemove(item.path); err != nil {
				result.Status = "partial"
				return result, err
			}
		}
		if item.kind == "handoff" {
			referenced, err := handoffIsReferenced(ctx, store, strings.TrimSuffix(strings.TrimPrefix(item.path, Directory+"/handoffs/"), ".json"), now)
			if err != nil {
				result.Status = "partial"
				return result, err
			}
			if referenced {
				result.Status = "partial"
				return result, safeio.ErrChanged
			}
		}
		if item.kind == "transfer" {
			preserve, err := transferRetentionCheck(ctx, store, item, now)
			if err != nil || preserve {
				result.Status = "partial"
				return result, errors.Join(err, safeio.ErrChanged)
			}
		}
		if err := store.RemoveIfDigest(ctx, item.path, item.digest, strictjson.MaxBytes); err != nil {
			result.Status = "partial"
			return result, err
		}
		result.Removed++
	}
	result.Status = "applied"
	return result, nil
}

func handoffIsReferenced(ctx context.Context, store *safeio.Store, digest string, now time.Time) (bool, error) {
	pins, err := TransferRetentionPins(ctx, store, now)
	if err != nil {
		return false, err
	}
	if pins.Handoffs[digest] {
		return true, nil
	}
	entries, err := retentionEntries(store, Directory+"/sessions")
	if err != nil {
		return false, err
	}
	total := 0
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if transientWrite.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") || !safeOpaque(id, idPattern.Compiled()) {
			return false, errors.New("session namespace changed during retention; handoffs preserved")
		}
		target, _ := path(id)
		raw, err := retainedBytes(store, target, &total)
		if err != nil {
			return false, err
		}
		value, err := decode(raw, store.Fingerprint(), id)
		if err != nil {
			return false, err
		}
		if value.HandoffSHA256 == digest {
			return true, nil
		}
	}
	current, err := readCurrentContext(ctx, store)
	if err != nil {
		return false, err
	}
	return current.HandoffSHA256 == digest, nil
}

func pruneRoutesLocked(ctx context.Context, store *safeio.Store, now time.Time, keep string) error {
	if _, err := store.RecoverRemovals(ctx, Directory+"/routes"); err != nil {
		return err
	}
	total := 0
	items, err := routeRetentionItems(ctx, store, now, keep, &total)
	if err != nil {
		return err
	}
	for _, item := range items {
		if err := store.RemoveIfDigest(ctx, item.path, item.digest, strictjson.MaxBytes); err != nil {
			return err
		}
	}
	return nil
}

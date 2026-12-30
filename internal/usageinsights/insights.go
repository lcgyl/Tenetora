// Package usageinsights makes read-only, bounded aggregates from retained native
// events. Metadata observations, proof checks and actual measured executions
// remain separate; raw prompts, sessions, commands and failures are never output.
package usageinsights

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/project"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

type Result map[string]any
type row struct {
	event history.Event
	data  map[string]any
}

var kinds = []string{"alignment-guard", "change-impact-preflight", "context-injection", "feature-delivery", "guard-action", "prompt-guard", "rules-context", "subagent-dispatch", "subagent-lifecycle", "verification-claim", "verification-start", "verification-execution", "feature-state-candidate-v1", "feature-contract-reset-v1", "git-guard-observation-v1"}
var actions = []string{"alignment", "claim", "commit", "completed", "external-input", "failed", "guard", "rules", "start", "unavailable", "check", "verify", "outcome"}
var claimID = lazypattern.New(`^gclaim-[0-9a-f]{32}$`)
var planID = lazypattern.New(`^[0-9a-f]{64}$`)
var proofID = lazypattern.New(`^gclaim-[0-9a-f]{32}$`)
var nativeRunID = lazypattern.New(`^vrg-[0-9a-f]{32}$`)

func text(data map[string]any, key string) string { value, _ := data[key].(string); return value }
func enum(value string, known []string) string {
	if slices.Contains(known, value) {
		return value
	}
	return "unknown"
}
func number(data map[string]any, key string) (int64, bool) {
	value, ok := data[key].(json.Number)
	if !ok {
		return 0, false
	}
	integer, err := value.Int64()
	return integer, err == nil && integer >= 0 && integer <= 1_000_000_000_000
}
func state(count int) string {
	if count == 0 {
		return "empty"
	}
	if count < 3 {
		return "insufficient-data"
	}
	return "ready"
}
func sumCounts(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

// Read never initializes a project/marker/history/cache and never reads old
// Python trail/cache files. Native receipts are authenticated for actual costs.
func Read(ctx context.Context, store *safeio.Store, days int, now time.Time) (Result, error) {
	if store == nil || now.IsZero() || days < 1 || days > 365 {
		return nil, errors.New("insights require explicit project, clock and days in1..365")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	metrics, metricsErr := hookmetrics.Read(ctx, store, days, now)
	if metricsErr != nil {
		metrics.Status, metrics.InvalidSamples = "invalid", max(metrics.InvalidSamples, 1)
	}
	window := map[string]any{"days": days, "start": now.UTC().Add(-time.Duration(days) * 24 * time.Hour).Format("2006-01-02"), "end": now.UTC().Format("2006-01-02"), "timezone": "UTC"}
	result := Result{"format": "tenetora-go-insights-v1", "version": 1, "read_only": true, "authorization_eligible": false, "legacy_data_adopted": false, "window": window, "hook_timing": metrics}
	if _, err := store.EntryKind(stateformat.Directory); errors.Is(err, fs.ErrNotExist) {
		result["status"], result["data_quality"] = "missing", map[string]any{"status": "missing", "events_seen": 0, "events_in_window": 0}
		return result, nil
	} else if err != nil {
		return invalid(result, err)
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil || stateformat.Validate(marker, store) != nil {
		return invalid(result, errors.New("native insights marker is missing or invalid"))
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return invalid(result, err)
	}
	if journal.Status == "missing" {
		result["status"], result["data_quality"] = "missing", map[string]any{"status": "missing", "events_seen": 0, "events_in_window": 0}
		return result, nil
	}
	selected := []row{}
	future, invalidTimes := 0, 0
	daysSeen, sessions := map[string]bool{}, map[string]bool{}
	start := now.Add(-time.Duration(days) * 24 * time.Hour)
	for _, event := range journal.Events {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		when := event.Body.Timestamp
		if when.IsZero() {
			invalidTimes++
			continue
		}
		if when.After(now) {
			future++
			continue
		}
		if when.Before(start) {
			continue
		}
		var data map[string]any
		if err := strictjson.Decode(event.Body.Data, &data); err != nil || data == nil {
			return invalid(result, errors.New("native event metadata is not a bounded object"))
		}
		selected = append(selected, row{event, data})
		daysSeen[when.UTC().Format("2006-01-02")] = true
		if event.Body.SessionID != "" {
			sessions[event.Body.OwnerID+"\x00"+event.Body.SessionID] = true
		}
	}
	quality := map[string]any{"status": state(len(selected)), "events_seen": len(journal.Events), "events_in_window": len(selected), "ignored_events": 0, "invalid_timestamps": invalidTimes, "future_events": future, "distinct_days": len(daysSeen), "distinct_sessions": len(sessions), "limitations": []string{"retained native events are observations; activity is not authorization", "raw sessions, prompts, commands and failure text are excluded"}}
	result["status"], result["data_quality"] = state(len(selected)), quality
	selected, activityQuality, err := normalizeNative(ctx, selected, journal)
	if err != nil {
		return nil, err
	}
	for name, value := range activityQuality {
		quality[name] = value
	}
	guardActions, failureKinds, failureTypes, claimKinds := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	guardPassed, guardFailed, alignmentTriggers, interventions := 0, 0, 0, 0
	failedClaims, blockedCommits, alignmentBlocks, externalBlocks, contextReuses := 0, 0, 0, 0, 0
	var charsSaved int64
	claimIDs := []string{}
	claimAttempts := 0
	for _, item := range selected {
		kind, action := enum(item.event.Body.Kind, kinds), enum(text(item.data, "action"), actions)
		status := enum(text(item.data, "status"), []string{"pass", "fail", "warn", "skip", "error", "unavailable"})
		if slices.Contains([]string{"guard-action", "alignment-guard", "prompt-guard"}, kind) {
			guardActions[action]++
			if status == "pass" {
				guardPassed++
			}
			if status == "fail" {
				guardFailed++
			}
		}
		if kind == "alignment-guard" {
			alignmentTriggers++
		}
		if kind == "verification-claim" {
			claimAttempts++
			if id := text(item.data, "claim_id"); claimID.MatchString(id) {
				claimIDs = append(claimIDs, id)
			}
		}
		if kind == "context-injection" {
			if text(item.data, "mode") == "reference" {
				contextReuses++
			}
			if n, ok := number(item.data, "estimated_chars_saved"); ok && charsSaved <= math.MaxInt64-n {
				charsSaved += n
			}
		}
		if status == "fail" {
			interventions++
			key := kind
			if action != "unknown" {
				key += ":" + action
			}
			failureTypes[key]++
			failureKinds[kind]++
			if kind == "verification-claim" {
				failedClaims++
			}
			if action == "commit" {
				blockedCommits++
			}
			if kind == "alignment-guard" || action == "alignment" {
				alignmentBlocks++
			}
			if kind == "prompt-guard" || action == "external-input" {
				externalBlocks++
			}
		}
	}
	slices.Sort(claimIDs)
	claimIDs = slices.Compact(claimIDs)
	passedClaims, invalidClaims, completionPreparations := 0, claimAttempts-len(claimIDs), 0
	authenticatedFailedClaims := 0
	if len(claimIDs) > 0 {
		inspections, inspectErr := claim.InspectHistories(ctx, store, claimIDs, "", now)
		if inspectErr != nil {
			invalidClaims += len(claimIDs)
		} else {
			for _, fact := range inspections {
				claimKinds[fact.Kind]++
				if fact.Kind == "completion" && !fact.CompletionCommitted {
					completionPreparations++
				}
				if fact.Status == "passed" && fact.JournalCommitted && (fact.Kind != "completion" || fact.CompletionCommitted) {
					passedClaims++
				} else if fact.Status != "passed" && fact.JournalCommitted {
					authenticatedFailedClaims++
				}
			}
		}
	}
	quality["invalid_claim_artifacts"] = invalidClaims
	failedClaims = authenticatedFailedClaims
	interventions += authenticatedFailedClaims
	if authenticatedFailedClaims > 0 {
		failureTypes["verification-claim"] += authenticatedFailedClaims
		failureKinds["verification-claim"] += authenticatedFailedClaims
	}
	var passRate *float64
	if attempts := sumCounts(guardActions); attempts > 0 {
		n := float64(guardPassed) / float64(attempts)
		passRate = &n
	}
	result["trend"] = map[string]any{"status": state(len(selected)), "guard": map[string]any{"attempts": sumCounts(guardActions), "passed": guardPassed, "failed": guardFailed, "pass_rate": passRate, "by_action": guardActions}, "claims": map[string]any{"attempts": claimAttempts, "passed": passedClaims, "failed": authenticatedFailedClaims, "unconfirmed": claimAttempts - passedClaims - authenticatedFailedClaims, "completion_preparations": completionPreparations, "failed_or_unconfirmed": claimAttempts - passedClaims, "by_kind": claimKinds, "average_delay": map[string]string{"status": "unavailable", "reason": "no-claim-delay-source"}}, "failure_types": failureTypes}
	most := ""
	for key, count := range failureTypes {
		if most == "" || count > failureTypes[most] || count == failureTypes[most] && key < most {
			most = key
		}
	}
	var mostValue *string
	if most != "" {
		mostValue = &most
	}
	result["patterns"] = map[string]any{"alignment_triggers": alignmentTriggers, "failure_by_event": failureKinds, "most_frequent_failure": mostValue}
	result["value_proof"] = map[string]any{"interventions": interventions, "failed_claims": failedClaims, "blocked_commits": blockedCommits, "alignment_blocks": alignmentBlocks, "external_input_blocks": externalBlocks, "context_reuse_events": contextReuses, "estimated_context_chars_saved": charsSaved, "estimated_context_tokens_saved": float64(charsSaved) / 4, "context_token_estimate_basis": "heuristic_chars_div_4"}
	rules, err := ruleEffectiveness(ctx, store, selected)
	if err != nil {
		return invalid(result, err)
	}
	result["rule_effectiveness"] = rules
	result["delegation_quality"] = delegationQuality(selected)
	result["delivery_outcomes"] = deliveryOutcomes(selected)
	result["verification_efficiency"] = verificationEfficiency(ctx, store, selected, journal)
	return result, ctx.Err()
}

func invalid(result Result, err error) (Result, error) {
	result["status"], result["data_quality"] = "invalid-data", map[string]any{"status": "invalid-data", "message": "native observation source cannot be validated"}
	return result, err
}

func safeRule(value string) bool {
	return value == ".tenetora/README.md" || (hasPrefix(value, []string{".tenetora/rules/", ".tenetora/workflows/", ".tenetora/guardrails/"}) && !slices.Contains(strings.Split(value, "/"), "..") && !strings.Contains(value, "\\") && inputguard.RedactData(value) == value && slices.Contains([]string{".md", ".json", ".sh", ".yaml", ".yml"}, extension(value)))
}
func extension(value string) string {
	if p := strings.LastIndexByte(value, '.'); p >= 0 {
		return value[p:]
	}
	return ""
}
func hasPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func ruleEffectiveness(ctx context.Context, store *safeio.Store, selected []row) (map[string]any, error) {
	keys := map[string]bool{}
	if kind, err := store.EntryKind(".tenetora/README.md"); err == nil && kind.IsRegular() {
		keys[".tenetora/README.md"] = true
	}
	pending := []string{".tenetora/rules", ".tenetora/workflows", ".tenetora/guardrails"}
	visited := 0
	for len(pending) > 0 {
		path := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		entries, err := store.ReadDirBounded(ctx, path, 10000)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			visited++
			if visited > 10000 {
				return nil, errors.New("rule observation exceeds10000 entries")
			}
			child := path + "/" + entry.Name()
			kind, err := store.EntryKind(child)
			if err != nil {
				return nil, err
			}
			if kind.IsDir() {
				if strings.Count(child, "/") > 64 {
					return nil, errors.New("rule observation exceeds depth bound")
				}
				pending = append(pending, child)
			} else if kind.IsRegular() && safeRule(child) {
				keys[child] = true
			}
		}
	}
	hits, last := map[string]int{}, map[string]string{}
	events := 0
	for _, item := range selected {
		if item.event.Body.Kind != "rules-context" {
			continue
		}
		events++
		files, _ := item.data["files"].([]any)
		for _, raw := range files {
			key, ok := raw.(string)
			if ok && safeRule(key) {
				keys[key] = true
				hits[key]++
				last[key] = item.event.Body.Timestamp.UTC().Format(time.RFC3339)
			}
		}
	}
	ordered := []string{}
	for key := range keys {
		ordered = append(ordered, key)
	}
	slices.Sort(ordered)
	items, zero, high := []map[string]any{}, []string{}, []string{}
	threshold := 0
	if len(hits) > 0 {
		threshold = max(5, int(math.Ceil(float64(sumCounts(hits))/float64(len(hits))*3)))
	}
	for _, key := range ordered {
		var at *string
		if last[key] != "" {
			n := last[key]
			at = &n
		}
		items = append(items, map[string]any{"rule_key": key, "hit_count": hits[key], "last_hit": at})
		if hits[key] == 0 {
			zero = append(zero, key)
		}
		if threshold > 0 && hits[key] >= threshold {
			high = append(high, key)
		}
	}
	status := "ready"
	if events == 0 {
		status = "insufficient-data"
	}
	return map[string]any{"status": status, "rules_context_events": events, "observed_rules": len(items), "total_hits": sumCounts(hits), "items": items, "zero_hit_keys": zero, "high_frequency_keys": high, "high_frequency_threshold": threshold, "limitations": []string{"rule loads do not prove enforcement or task success", "zero-hit rules may be new, optional or outside the window"}}, nil
}

func delegationQuality(rows []row) map[string]any {
	latest := map[string]map[string]any{}
	for _, row := range rows {
		if row.event.Body.Kind == "subagent-dispatch" {
			if id := text(row.data, "dispatch_id"); nativeDispatchID(row.data, id) {
				latest[id] = row.data
			}
		}
	}
	counts := map[string]int{}
	feedback, confirmed, regressions, passed, failed := 0, 0, 0, 0, 0
	for _, data := range latest {
		if text(data, "status") == "started" {
			continue
		}
		counts[enum(text(data, "status"), []string{"passed", "blocker", "failed", "unavailable"})]++
		if slices.Contains([]string{"confirmed", "not-confirmed", "unclear", "not-applicable"}, text(data, "finding_outcome")) || slices.Contains([]string{"passed", "failed", "blocked", "not-run", "not-applicable"}, text(data, "fix_regression")) || slices.Contains([]string{"passed", "failed", "blocked", "not-run", "not-applicable"}, text(data, "verification_status")) {
			feedback++
		}
		if text(data, "finding_outcome") == "confirmed" {
			confirmed++
		}
		if text(data, "fix_regression") == "failed" {
			regressions++
		}
		if text(data, "verification_status") == "passed" {
			passed++
		}
		if text(data, "verification_status") == "failed" {
			failed++
		}
	}
	status := "ready"
	if sumCounts(counts) == 0 {
		status = "insufficient-data"
	}
	return map[string]any{"status": status, "dispatches": sumCounts(counts), "passed": counts["passed"], "blockers": counts["blocker"], "failed": counts["failed"], "unavailable": counts["unavailable"], "feedback_recorded": feedback, "finding_confirmed": confirmed, "fix_regressions": regressions, "verification_passed": passed, "verification_failed": failed, "limitations": []string{"explicit metadata only; no report bodies or host-process success inference"}}
}

func deliveryOutcomes(rows []row) map[string]any {
	latest := map[string]map[string]any{}
	observations, missing := 0, 0
	for _, row := range rows {
		if row.event.Body.Kind != "feature-delivery" || !slices.Contains([]string{"verify", "outcome"}, text(row.data, "action")) && text(row.data, "outcome") != "reopened" {
			continue
		}
		observations++
		feature, task := text(row.data, "feature_id"), text(row.data, "task_id")
		if feature == "" || task == "" || len(feature) > 128 || len(task) > 128 {
			missing++
			continue
		}
		key := feature + "\x00" + task
		if latest[key] == nil {
			latest[key] = map[string]any{}
		}
		for k, v := range row.data {
			latest[key][k] = v
		}
	}
	counts := map[string]int{}
	durations := []int64{}
	for _, data := range latest {
		outcome := text(data, "outcome")
		if outcome == "" {
			outcome = "unlabeled"
		}
		counts[enum(outcome, []string{"accepted", "reopened", "rejected", "unknown", "unlabeled"})]++
		if n, ok := number(data, "duration_ms"); ok {
			durations = append(durations, n)
		}
	}
	slices.Sort(durations)
	var average, median *float64
	if len(durations) > 0 {
		var total float64
		for _, n := range durations {
			total += float64(n)
		}
		a := total / float64(len(durations))
		average = &a
		m := float64(durations[len(durations)/2])
		if len(durations)%2 == 0 {
			m = (m + float64(durations[len(durations)/2-1])) / 2
		}
		median = &m
	}
	status := "ready"
	if len(latest) == 0 {
		status = "insufficient-data"
	}
	return map[string]any{"status": status, "tasks": len(latest), "observations": observations, "missing_task_identity": missing, "outcomes": counts, "duration_ms": map[string]any{"recorded": len(durations), "average": average, "median": median}, "limitations": []string{"explicit observational labels; no causal effect or task wall-time inference", "native feature state hash events do not carry historical outcomes and are not invented as delivery labels"}}
}

func verificationEfficiency(ctx context.Context, store *safeio.Store, rows []row, journal history.Snapshot) map[string]any {
	atStart := map[string]string{}
	decisionConflicts := map[string]bool{}
	for _, item := range rows {
		if item.event.Body.Kind != "feature-delivery" || text(item.data, "action") != "check" || item.data["_native_observation"] != true {
			continue
		}
		ids, _ := item.data["execution_run_ids"].([]string)
		decision := text(item.data, "decision_at_start")
		if !slices.Contains([]string{"reuse", "targeted", "rerun"}, decision) {
			decision = "unknown"
		}
		for _, id := range ids {
			if previous, ok := atStart[id]; ok && previous != decision {
				decisionConflicts[id] = true
			} else {
				atStart[id] = decision
			}
		}
	}
	decisions := map[string]int{}
	subjects, actors, proofs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	unknownActors := 0
	for _, row := range rows {
		if row.event.Body.Kind != "guard-action" || text(row.data, "action") != "commit" {
			continue
		}
		plan, ok := row.data["verification_plan"].(map[string]any)
		if !ok {
			continue
		}
		decision, id := text(plan, "decision"), text(plan, "plan_id")
		if !slices.Contains([]string{"reuse", "targeted", "rerun"}, decision) || !planID.MatchString(id) {
			continue
		}
		decisions[decision]++
		subjects[id] = true
		owner, goal := text(row.data, "actor_owner_id"), text(row.data, "actor_goal_hash")
		if owner == "" || goal == "" {
			unknownActors++
		} else {
			actors[owner+"\x00"+goal+"\x00"+id] = true
		}
		if decision == "reuse" && text(plan, "check_status") == "pass" && plan["eligible"] == true {
			values, _ := plan["claim_proofs"].([]any)
			for _, raw := range values {
				p, ok := raw.(string)
				if ok && proofID.MatchString(p) {
					proofs[p] = true
				}
			}
		}
	}
	runEvents := map[string][]history.Event{}
	selected := map[string]history.Event{}
	conflicting := map[string]bool{}
	duplicates, invalidCount := 0, 0
	for _, event := range journal.Events {
		var id string
		switch event.Body.Kind {
		case "verification-start", "verification-execution":
			var fields map[string]any
			if strictjson.Decode(event.Body.Data, &fields) == nil {
				candidate := text(fields, "run_id")
				if nativeRunID.MatchString(candidate) {
					id = candidate
				}
			}
		}
		if id != "" {
			runEvents[id] = append(runEvents[id], event)
		}
	}
	for _, row := range rows {
		if row.event.Body.Kind != "verification-execution" {
			continue
		}
		value, err := verification.DecodeExecutionEvent(row.event.Body.Data)
		if err != nil {
			invalidCount++
			if id := text(row.data, "run_id"); nativeRunID.MatchString(id) {
				conflicting[id] = true
			}
			continue
		}
		if previous, ok := selected[value.RunID]; ok {
			if string(previous.Body.Data) != string(row.event.Body.Data) || previous.Body.OwnerID != row.event.Body.OwnerID {
				conflicting[value.RunID] = true
			} else {
				duplicates++
			}
		} else {
			selected[value.RunID] = row.event
		}
	}
	passed, failed, recorded, measured, missing := 0, 0, 0, int64(0), 0
	for id := range decisionConflicts {
		conflicting[id] = true
	}
	byDecision := map[string]int{}
	for id, event := range selected {
		if conflicting[id] || decisionConflicts[id] {
			continue
		}
		value, _ := verification.DecodeExecutionEvent(event.Body.Data)
		observed, err := verification.ReadObservedHistoricalFactsSnapshot(ctx, store, store.Path(), event.Body.OwnerID, project.StateDirectory+"/verification-runs/"+id+"/receipt.json", history.Snapshot{Events: runEvents[id]})
		if err != nil || observed.ReceiptSHA256 != value.Receipt {
			missing++
			continue
		}
		recorded++
		decision := atStart[id]
		if decision == "" {
			decision = "unknown"
		}
		byDecision[decision]++
		if observed.Body.Status == "passed" && observed.Body.ExitCode == 0 {
			passed++
		} else {
			failed++
		}
		measured += observed.Body.FinishedAt.Sub(observed.Body.StartedAt).Milliseconds()
	}
	var cost *int64
	if recorded > 0 {
		cost = &measured
	}
	status := "ready"
	if len(subjects) == 0 && recorded == 0 {
		status = "insufficient-data"
	}
	return map[string]any{"status": status, "decision_observations": decisions, "distinct_plan_subjects": len(subjects), "distinct_reported_owner_goal_subjects": len(actors), "observations_with_unknown_actor_or_goal": unknownActors, "distinct_consumed_proofs": len(proofs), "consumption_boundary": "finalized native guard checked the explicit proof; no actual commit or avoided execution is inferred", "execution_runs": map[string]any{"recorded": recorded, "passed": passed, "failed": failed, "missing_identity": invalidCount, "duplicate_observations": duplicates, "conflicting_identities": len(conflicting), "unconfirmed_receipts": missing, "durations_recorded": recorded, "missing_duration": 0, "by_decision_at_start": byDecision, "measured_duration_ms": cost}, "saved_time_ms": nil, "provider_tokens": nil, "limitations": []string{"actual costs require original native receipt/start/result binding, separately from decision metadata", "no saved time, task wall time or provider billing inference"}}
}

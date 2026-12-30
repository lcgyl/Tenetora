package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/impact"
)

func (a *auditor) stateVerified(name string) bool {
	for _, check := range a.report.Validation.StateChecks {
		if check.Name == name {
			return check.Status == "passed" || check.Status == "not-present"
		}
	}
	return false
}

func (a *auditor) stateChecks() {
	ignore := a.text(".tenetora/.gitignore")
	for _, entry := range []string{"state/alignment-session.json", "state/alignment-sessions/", "state/alignment-history/", "state/alignment-lifecycle.json", "state/.*.lock", "state/go-v1/"} {
		if !ignoredEntry(ignore, entry) {
			a.add("alignment-runtime-state-not-ignored", "")
			break
		}
	}
	if !ignoredEntry(ignore, ".cache/") && !ignoredEntry(ignore, ".cache/subagents/") {
		a.add("subagent-report-cache-not-ignored", "")
	}
	if !ignoredEntry(ignore, "state/delegation-state.json") {
		a.add("delegation-runtime-state-not-ignored", "")
	}
	if a.stateVerified("alignment-namespace") {
		sessions, err := alignment.List(a.ctx, a.store, a.options.Now)
		if err != nil {
			a.blocked("native alignment summaries could not be observed after validation")
		} else {
			for _, session := range sessions {
				if session.Actionable || slices.Contains([]string{"active", "checkpoint", "paused", "blocked", "awaiting-confirmation"}, session.Status) {
					a.add("alignment-session-unresolved", alignment.Directory+"/sessions/"+session.ID+".json", session.Status)
				}
			}
		}
	}
	if a.stateVerified("loop-delegation-review") {
		state, err := control.DelegationStatus(a.ctx, a.store, control.Identity{}, true)
		if err != nil {
			a.blocked("native delegation/review observation changed after validation")
		} else {
			for _, dispatch := range state.Dispatches {
				if dispatch.Resolution.ContractStatus == "soft-boundary" {
					code := "subagent-soft-boundary"
					if dispatch.Role == "security-auditor" || dispatch.Role == "implementer" {
						code = "strict-subagent-soft-boundary"
					}
					a.add(code, control.Path, dispatch.Role)
				}
				if dispatch.Resolution.Mode != "unspecified" && dispatch.Contract.SHA256 == "" {
					a.add("subagent-contract-hash-missing", control.Path)
				}
			}
		}
	}
	// The selected native report directory is an advisory cache. Inspect only
	// immediate report metadata; never load a cache report as active policy.
	entries, err := a.store.ReadDirBounded(a.ctx, ".tenetora/.cache/go-v1/subagents", validationEntryLimit)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		a.blocked("native subagent cache metadata cannot be observed")
	}
	count := 0
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".md") {
			count++
		}
	}
	if count > 20 {
		a.add("subagent-report-cache-over-limit", ".tenetora/.cache/go-v1/subagents", fmt.Sprint(count), "20")
	}
}

type advisoryEvent struct {
	kind string
	data map[string]any
}

func (a *auditor) effectiveness() {
	for _, context := range []string{"build", "test", "commit", "external-input", "change-impact"} {
		covered := false
		for _, slot := range frozen.ContextSlots[context] {
			for _, selected := range slot {
				covered = covered || a.exists(selected)
			}
		}
		if !covered {
			a.add("missing-governance-context-coverage", "", context)
		}
	}
	if !a.stateVerified("native-history") {
		return
	}
	journal, err := history.ReadRetained(a.ctx, a.store)
	if err != nil {
		a.blocked("native governance journal changed after shared validation")
		return
	}
	if journal.Status == "missing" {
		a.add("governance-trail-missing", history.Directory)
		return
	}
	if len(journal.Events) == 0 {
		a.add("governance-trail-empty", history.Directory)
		return
	}
	events := []advisoryEvent{}
	types := map[string]bool{}
	latestRoute := -1
	claims := []string{}
	for _, event := range journal.Events {
		// The old score-history file did not manufacture rule/guard consumption
		// events. Consolidating native metrics in this journal must not change
		// that contract or lower a score merely for --record-history itself.
		if event.Body.Kind == scoreEventKind {
			continue
		}
		data := map[string]any{}
		if json.Unmarshal(event.Body.Data, &data) != nil {
			a.blocked("verified native event metadata could not be projected")
			return
		}
		events = append(events, advisoryEvent{event.Body.Kind, data})
		types[event.Body.Kind] = true
		if event.Body.Kind == "route" {
			latestRoute = len(events) - 1
		}
		if event.Body.Kind == "verification-claim" {
			claims = append(claims, stringValue(data["claim_id"]))
		}
	}
	if len(events) == 0 {
		a.add("governance-trail-missing", history.Directory)
		return
	}
	if !types["rules-context"] {
		a.add("rules-context-history-missing", history.Directory)
	}
	if !types["guard-action"] {
		a.add("guard-action-history-missing", history.Directory)
	}
	if latestRoute >= 0 {
		contexts, _ := events[latestRoute].data["recommended_contexts"].([]any)
		if slices.ContainsFunc(contexts, func(value any) bool { return value == "change-impact" }) {
			a.impactEffectiveness(events[latestRoute+1:])
		}
	}
	for index := len(events) - 1; index > latestRoute; index-- {
		entry := events[index]
		if entry.kind != "alignment-guard" || stringValue(entry.data["risk_level"]) != "high" {
			continue
		}
		// An advisory event cannot manufacture an alignment proof. Only the
		// guard producer's explicit checked-success signal counts as observed
		// usage; the audit result still grants no authority to use that proof.
		if stringValue(entry.data["status"]) != "pass" || entry.data["alignment_verified"] != true {
			a.add("alignment-guard-history-missing", history.Directory)
		}
		break
	}
	a.claimEffectiveness(claims)
}

func (a *auditor) claimEffectiveness(ids []string) {
	if len(ids) == 0 {
		a.add("verification-completion-history-missing", history.Directory)
		return
	}
	currentID := ids[len(ids)-1]
	unique := []string{}
	seen := map[string]bool{}
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	// One authoritative retained projection authenticates the original records
	// and only the latest current source/authority, using the caller's sole
	// clock and original pinned store. Historical facts grant no permission.
	if a.options.beforeClaimInspection != nil {
		a.options.beforeClaimInspection()
	}
	inspections, err := claim.InspectHistories(a.ctx, a.store, unique, currentID, a.options.Now)
	if err != nil {
		a.blocked("native verification history inspection is incomplete; this does not by itself establish that retained data is corrupt")
		return
	}
	final, err := history.ReadRetained(a.ctx, a.store)
	if err != nil {
		a.blocked("native verification history could not be re-observed at the terminal boundary")
		return
	}
	finalIDs := []string{}
	for _, event := range final.Events {
		if event.Body.Kind == "verification-claim" {
			var metadata map[string]any
			if json.Unmarshal(event.Body.Data, &metadata) != nil {
				a.blocked("native verification history metadata could not be projected")
				return
			}
			finalIDs = append(finalIDs, stringValue(metadata["claim_id"]))
		}
	}
	if !slices.Equal(ids, finalIDs) {
		a.blocked("native verification claims changed during inspection; rerun the read-only audit for the current history")
		return
	}
	a.claimFindings(unique, currentID, inspections)
}

func (a *auditor) claimFindings(unique []string, currentID string, inspections map[string]claim.HistoryInspection) {
	completed := false
	for _, id := range unique {
		observed, present := inspections[id]
		if !present || !observed.JournalCommitted {
			a.blocked("native verification history projection is missing an exact retained record")
			return
		}
		completed = completed || observed.Kind == "completion" && observed.CompletionCommitted
	}
	if !completed {
		a.add("verification-completion-history-missing", history.Directory)
	}
	latest := inspections[currentID]
	if !latest.CurrentValid {
		a.note("latest authenticated native verification history is retained; current verification validity is " + latest.CurrentReasonCode + "; historical facts grant no operation authority")
	}
	if latest.Kind == "failed" || latest.Kind == "blocked" || latest.Status != "passed" {
		a.add("verification-latest-failed", history.Directory)
		return
	}
	if completed && latest.Kind != "completion" {
		a.add("verification-latest-not-completion", history.Directory)
		return
	}
	if latest.Kind == "completion" && !latest.CompletionCommitted {
		a.note("the latest native completion record is a retained preparation without a matching immutable completion receipt; it does not count as completed history")
	}
}

func (a *auditor) impactEffectiveness(events []advisoryEvent) {
	lifecycle := "missing"
	for _, event := range events {
		if event.kind == "change-impact-candidate-v1" {
			lifecycle = stringValue(event.data["lifecycle_status"])
		}
	}
	if lifecycle != "missing" {
		observed, err := impact.Status(a.ctx, a.store.Path())
		if err != nil || observed.Status == "error" {
			lifecycle = "invalid"
		} else {
			lifecycle = observed.Lifecycle
			if lifecycle == "completed" && observed.Record != nil && observed.Record.FirstPass {
				return
			}
		}
	}
	messages := map[string]string{
		"missing":   "The latest routed task recommends change-impact analysis, but no preflight lifecycle event is recorded.",
		"active":    "The latest routed task has an active change-impact preflight that has not been completed.",
		"failed":    "The latest routed task has a failed change-impact preflight.",
		"cancelled": "The latest routed task cancelled its change-impact preflight without completed evidence.",
	}
	message := messages[lifecycle]
	if message == "" {
		message = "The latest routed task has an invalid change-impact lifecycle state: " + lifecycle + "."
	}
	a.issue(Issue{"warning", "governance_effectiveness", "change-impact-preflight-" + lifecycle, impact.Path, message, "Run `tenetora impact --start ...` before editing, then `tenetora impact --complete ...` after structural rescan and verification."})
}

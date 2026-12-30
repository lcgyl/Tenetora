package hook

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

func recentGovernanceFeedback(ctx context.Context, store *safeio.Store, lang string, now time.Time) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	snapshot, err := history.Read(ctx, store)
	if err != nil {
		return ""
	}
	cutoff := now.Add(-14 * 24 * time.Hour)
	recent := make([]history.Event, 0, len(snapshot.Events))
	claimIDs := make(map[string]bool)
	claimSequence := make(map[uint64]string)
	var ids []string
	for _, event := range slices.Backward(snapshot.Events) {
		if event.Body.Timestamp.Before(cutoff) || event.Body.Timestamp.After(now) {
			continue
		}
		recent = append(recent, event)
		if event.Body.Kind != "verification-claim" || len(ids) >= 12 {
			continue
		}
		var meta struct {
			ID  string `json:"claim_id"`
			SHA string `json:"claim_sha256"`
		}
		if strictjson.DecodeFields(event.Body.Data, &meta, "claim_id", "claim_sha256") == nil && !claimIDs[meta.ID] {
			ids = append(ids, meta.ID)
			claimIDs[meta.ID] = true
			claimSequence[event.Body.Sequence] = meta.ID
		}
	}
	var claims map[string]claim.HistoryInspection
	if len(ids) > 0 {
		claims, _ = claim.InspectHistories(ctx, store, ids, "", now)
	}
	seen := map[string]bool{}
	lines := []string{}
	for _, event := range recent {
		label, detail, pass := feedbackEvent(event, claims[claimSequence[event.Body.Sequence]], lang)
		if label == "" || seen[label] {
			continue
		}
		seen[label] = true
		if !pass {
			lines = append(lines, "- "+label+" ("+detail+")")
			if len(lines) == 3 {
				break
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return text(lang, "## Recent Tenetora governance feedback", "## 最近的 Tenetora 治理反馈") + "\n" + strings.Join(lines, "\n")
}

func feedbackEvent(event history.Event, fact claim.HistoryInspection, lang string) (label, detail string, pass bool) {
	switch event.Body.Kind {
	case observation.Kind:
		value, err := observation.Decode(event, nil)
		if err != nil || value.Guard == nil || !value.Guard.Evaluated {
			return "", "", false
		}
		guard := value.Guard
		if guard.Status == "pass" {
			return "guard-action:" + guard.Action, "", true
		}
		if guard.Status == "fail" {
			detail := text(lang, "failed", "未通过")
			if len(guard.FailedChecks) > 0 {
				detail += text(lang, ", checks: ", "，检查项：") + strings.Join(guard.FailedChecks, ", ")
			}
			return "guard-action:" + guard.Action, detail, false
		}
	case "verification-claim":
		if !fact.JournalCommitted {
			return "", "", false
		}
		if fact.Status == "passed" && (fact.Kind != "completion" || fact.CompletionCommitted) {
			return "verification-claim:claim", "", true
		}
		if fact.Status == "failed" {
			return "verification-claim:claim", text(lang, "verification: failed", "验证：未通过"), false
		}
	}
	return "", "", false
}

package usageinsights

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

// Native activity is decoded against one exact schema/source reference. Loose
// legacy-shaped metadata is not promoted into native producer evidence.
func normalizeNative(ctx context.Context, rows []row, journal history.Snapshot) ([]row, map[string]int, error) {
	validator := observation.NewSourceValidator(ctx, journal)
	type decoded struct {
		row         row
		value       observation.Event
		fingerprint string
		sourceKey   string
	}
	items := []decoded{}
	byID := map[string]decoded{}
	bySource := map[string]decoded{}
	badIDs, badSources := map[string]bool{}, map[string]bool{}
	quality := map[string]int{"invalid_activity_observations": 0, "duplicate_activity_observations": 0, "conflicting_activity_observations": 0}
	for _, item := range rows {
		if err := ctx.Err(); err != nil {
			return nil, quality, err
		}
		if item.event.Body.Kind != observation.Kind {
			data := map[string]any{}
			kind := item.event.Body.Kind
			if kind == "verification-start" || kind == "verification-execution" || kind == "verification-claim" || kind == "rules-context" && item.event.Body.OwnerID == "rules-consumer" || kind == "guard-action" && item.event.Body.OwnerID == "guardrails-observer" {
				data = item.data
			} else if kind == "guard-action" || kind == "alignment-guard" || kind == "prompt-guard" || kind == "rules-context" || kind == "feature-delivery" || kind == "subagent-dispatch" || kind == "context-injection" {
				item.event.Body.Kind = "unclassified-activity"
			}
			item.data = data
			items = append(items, decoded{row: item})
			continue
		}
		value, err := observation.DecodeWithValidator(item.event, validator)
		if err != nil {
			if ctx.Err() != nil {
				return nil, quality, ctx.Err()
			}
			quality["invalid_activity_observations"]++
			continue
		}
		copy := value
		copy.ID = ""
		fingerprint := observation.HashValue(copy)
		key := ""
		if value.Feature != nil {
			key = value.Source.Kind + "\x00" + value.Source.CandidateEventID + "\x00" + value.Feature.FeatureID + "\x00" + value.Feature.TaskID
		}
		if value.Dispatch != nil {
			key = value.Source.Kind + "\x00" + value.Source.CandidateEventID + "\x00" + value.Dispatch.ID
		}
		entry := decoded{item, value, fingerprint, key}
		if previous, ok := byID[value.ID]; ok {
			if previous.fingerprint == fingerprint {
				quality["duplicate_activity_observations"]++
			} else {
				badIDs[value.ID] = true
				if key != "" {
					badSources[key] = true
				}
				if previous.sourceKey != "" {
					badSources[previous.sourceKey] = true
				}
				quality["conflicting_activity_observations"]++
			}
			continue
		}
		byID[value.ID] = entry
		if key != "" {
			if previous, ok := bySource[key]; ok {
				if previous.fingerprint == fingerprint {
					quality["duplicate_activity_observations"]++
				} else {
					badSources[key] = true
					quality["conflicting_activity_observations"]++
				}
				continue
			}
			bySource[key] = entry
		}
		items = append(items, entry)
	}
	result := []row{}
	for _, entry := range items {
		if err := ctx.Err(); err != nil {
			return nil, quality, err
		}
		if entry.value.ID == "" {
			result = append(result, entry.row)
			continue
		}
		if badIDs[entry.value.ID] || entry.sourceKey != "" && badSources[entry.sourceKey] {
			continue
		}
		value := entry.value
		item := entry.row
		data := map[string]any{"_native_observation": true}
		item.event.Body.Kind = value.Type
		if fact := value.Feature; fact != nil {
			data["action"], data["feature_id"], data["task_id"], data["outcome"] = fact.Action, fact.FeatureID, fact.TaskID, fact.Outcome
			if fact.DurationMS != nil {
				data["duration_ms"] = json.Number(strconv.FormatInt(*fact.DurationMS, 10))
			}
			data["decision_at_start"], data["plan_at_start_sha256"], data["execution_run_ids"] = fact.DecisionAtStart, fact.PlanAtStartSHA256, fact.ExecutionRunIDs
		}
		if fact := value.Dispatch; fact != nil {
			data["dispatch_id"], data["status"], data["finding_outcome"], data["fix_regression"], data["verification_status"] = fact.ID, fact.Status, fact.FindingOutcome, fact.FixRegression, fact.VerificationStatus
		}
		if fact := value.Context; fact != nil {
			data["mode"], data["estimated_chars_saved"] = fact.Mode, json.Number(strconv.FormatInt(fact.EstimatedCharsSaved, 10))
		}
		if fact := value.Guard; fact != nil {
			data["action"], data["status"] = fact.Action, fact.Status
			if fact.Action == "alignment" {
				item.event.Body.Kind = "alignment-guard"
			}
			if fact.Action == "external-input" {
				item.event.Body.Kind = "prompt-guard"
			}
			if plan := fact.Plan; plan != nil {
				proofs := []any{}
				for _, id := range plan.ClaimProofs {
					proofs = append(proofs, id)
				}
				data["verification_plan"] = map[string]any{"decision": plan.Decision, "plan_id": plan.ID, "eligible": plan.Eligible, "check_status": plan.CheckStatus, "claim_proofs": proofs}
				data["actor_owner_id"], data["actor_goal_hash"] = plan.ActorOwnerSHA256, plan.ActorGoalSHA256
			}
		}
		item.data = data
		result = append(result, item)
	}
	return result, quality, ctx.Err()
}

func nativeDispatchID(data map[string]any, id string) bool {
	return data["_native_observation"] == true && strings.HasPrefix(id, "dspg-") && len(id) == 21
}

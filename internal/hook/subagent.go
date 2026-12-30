package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/hostcontext"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/statepublication"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// SubagentOutput contains native lifecycle metadata, never an agent prompt,
// raw host agent ID, execution receipt or semantic review result.
type SubagentOutput struct {
	Response                  Response
	Emit                      bool
	EventName, Status         string // skip, error, observed; never semantic pass
	DispatchEvent             string // start, completed, failed or cancelled; ordinary observation only
	ObservationID, DispatchID string
	Revision                  uint64
	OwnCommitted              bool // current publication only when OwnCommitKnown
	OwnCommitKnown            bool // false is unknown, never evidence of no write
}

func subagentMode(mode string) bool { return mode == "subagent-start" || mode == "subagent-stop" }

func subagentSpace(char rune) bool { return unicode.IsSpace(char) || char >= 0x1c && char <= 0x1f }
func subagentLower(value string) string {
	return strings.ToLower(strings.ReplaceAll(value, "İ", "i\u0307"))
}

// JSON numbers stay tokens after the production decoder. Zero is false even
// when written -0.00e999999; parsing through float64 would overflow or lose it.
func subagentTruthy(value any) bool {
	switch value := value.(type) {
	case nil:
		return false
	case bool:
		return value
	case string:
		return value != ""
	case json.Number:
		mantissa := strings.FieldsFunc(string(value), func(char rune) bool { return char == 'e' || char == 'E' })
		if len(mantissa) == 0 {
			return false
		}
		return strings.ContainsAny(mantissa[0], "123456789")
	case float64:
		return value != 0
	case float32:
		return value != 0
	case int:
		return value != 0
	case int64:
		return value != 0
	case []any:
		return len(value) != 0
	case map[string]any:
		return len(value) != 0
	default:
		return true // unsupported Go-only values fail canonical JSON encoding
	}
}

func subagentText(value any) (string, error) {
	if value, ok := value.(string); ok {
		return value, nil
	}
	return externalJSON(value)
}

func subagentCarrier(event map[string]any) (string, error) {
	carrier := ""
	for _, key := range []string{"agent_type", "agentType", "subagent_type", "subagentType"} {
		if !subagentTruthy(event[key]) {
			continue
		}
		value, err := subagentText(event[key])
		if err != nil {
			return "", err
		}
		value = subagentLower(strings.TrimFunc(value, subagentSpace))
		if value == "" {
			continue
		}
		if carrier != "" && carrier != value {
			return "", nil
		}
		carrier = value
	}
	if carrier != "" {
		return carrier, nil
	}
	value := event["name"]
	if !subagentTruthy(value) {
		return "", nil
	}
	name, err := subagentText(value)
	return subagentLower(strings.TrimFunc(name, subagentSpace)), err
}

func subagentObservationID(event map[string]any, platform string, identity hostcontext.Context) (string, error) {
	var agent any
	for _, key := range []string{"agent_id", "agentId", "subagent_id", "subagentId", "task_id", "taskId"} {
		if subagentTruthy(event[key]) {
			agent = []any{"stable", event[key]}
			break
		}
	}
	if agent == nil {
		canonical, err := externalJSON(event)
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256([]byte(canonical))
		agent = []any{"event", hex.EncodeToString(digest[:])}
	}
	var payloadSession any = "unknown-session"
	for _, key := range []string{"session_id", "sessionId"} {
		if subagentTruthy(event[key]) {
			payloadSession = event[key]
			break
		}
	}
	// The tagged typed tuple makes delimiters/JSON types unambiguous. This is
	// a new native association; it never reproduces or reads Python cache IDs.
	seed, err := externalJSON([]any{"tenetora-go-subagent-v1", platform, identity.OwnerID, identity.SessionID, payloadSession, agent})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(seed))
	return "ah-observation-" + hex.EncodeToString(digest[:10]), nil
}

func subagentCandidates(platform string) (map[string]string, error) {
	var document map[string]json.RawMessage
	if err := strictjson.Decode(tenetora.PlatformContractBytes(), &document); err != nil {
		return nil, err
	}
	var platforms map[string]json.RawMessage
	if err := strictjson.Decode(document["platforms"], &platforms); err != nil {
		return nil, err
	}
	var descriptor map[string]json.RawMessage
	if err := strictjson.Decode(platforms[platform], &descriptor); err != nil {
		return nil, err
	}
	var delegation map[string]json.RawMessage
	if err := strictjson.Decode(descriptor["delegation"], &delegation); err != nil {
		return nil, err
	}
	var candidates map[string]string
	err := strictjson.Decode(delegation["builtin_role_candidates"], &candidates)
	return candidates, err
}

func subagentResolution(carrier, platform string, snapshot control.DelegationSnapshot) (string, control.Resolution, string, bool, error) {
	candidates, err := subagentCandidates(platform)
	if err != nil {
		return "", control.Resolution{}, "", false, err
	}
	active := snapshot.Review
	if active.Status == "reviewing" || active.Status == "fixing" {
		for _, dispatch := range snapshot.Dispatches {
			resolution := dispatch.Resolution
			if dispatch.ID != active.ActiveDispatchID || dispatch.Status != "started" || resolution.HostTool != platform || subagentLower(strings.TrimFunc(resolution.HostAgent, subagentSpace)) != carrier {
				continue
			}
			if resolution.Mode == "builtin-role-injection" {
				if subagentLower(strings.TrimFunc(candidates[dispatch.Role], subagentSpace)) != carrier {
					continue
				}
			} else if resolution.Mode != "dedicated" {
				continue
			}
			return dispatch.Role, resolution, dispatch.ID, true, nil
		}
		return "", control.Resolution{}, "", false, nil
	}
	for _, candidate := range candidates {
		if subagentLower(strings.TrimFunc(candidate, subagentSpace)) == carrier {
			return "", control.Resolution{}, "", false, nil
		}
	}
	role := ""
	for _, family := range []struct {
		role    string
		markers []string
	}{
		{"security-auditor", []string{"security", "secure", "安全", "注入"}},
		{"code-reviewer", []string{"review", "reviewer", "审查", "评审"}},
		{"codebase-scout", []string{"scout", "explore", "research", "investigat", "架构", "调查"}},
		{"implementer", []string{"implement", "fix", "repair", "修复", "实现"}},
	} {
		for _, marker := range family.markers {
			if strings.Contains(carrier, marker) {
				role = family.role
				break
			}
		}
		if role != "" {
			break
		}
	}
	return role, control.Resolution{}, "", role != "", nil
}

func subagentStopStatus(event map[string]any) (string, error) {
	var value any = "passed"
	for _, key := range []string{"status", "result_status"} {
		if subagentTruthy(event[key]) {
			value = event[key]
			break
		}
	}
	raw, err := subagentText(value)
	if err != nil {
		return "", err
	}
	switch subagentLower(raw) { // frozen handler does not strip status
	case "cancelled", "canceled":
		return "cancelled", nil
	case "fail", "failed", "error":
		return "failed", nil
	default:
		return "completed", nil
	}
}

func subagentRecorded(out SubagentOutput, dispatch control.Dispatch, previous, revision uint64, err error) SubagentOutput {
	if dispatch.ID == "" || dispatch.Observation.ID != out.ObservationID || revision < previous {
		return out
	}
	if err != nil {
		publication, current := statepublication.ResultFromError(err)
		if !current || !publication.Publication.Committed {
			return out // RecoveryError is deliberately excluded by the core API
		}
		out.OwnCommitKnown, out.OwnCommitted = true, true
	} else if previous > 0 {
		// Compare the revision held by this transaction with its final
		// revision. An idempotent replay has no commit of its own.
		out.OwnCommitKnown, out.OwnCommitted = true, revision > previous
	}
	out.DispatchID, out.Revision = dispatch.ID, revision
	return out
}

// PrepareSubagent uses the caller's retained project Store and fence. It never
// reopens a pathname, dispatches agents or records a semantic success. The
// caller owns strict raw/event/root validation and actual stdout delivery.
func PrepareSubagent(ctx context.Context, mode string, event map[string]any, options Options, identity hostcontext.Context, store *safeio.Store, fence func() error) (SubagentOutput, error) {
	out := SubagentOutput{Status: "skip"}
	if mode == "subagent-start" {
		out.EventName = "SubagentStart"
	} else if mode == "subagent-stop" {
		out.EventName = "SubagentStop"
	} else {
		return out, errors.New("unsupported subagent callback mode")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if event == nil || store == nil || fence == nil || (options.Platform != "claude" && options.Platform != "codex" && options.Platform != "zcode") {
		return out, errors.New("subagent callback boundary is unavailable")
	}
	if err := fence(); err != nil {
		return out, err
	}
	if identity.SessionID == "" || identity.OwnerID == "" {
		return out, nil
	}
	if identity.Tool != options.Platform {
		return out, errors.New("subagent identity does not match selected host")
	}
	actor := control.Identity{SessionID: identity.SessionID, OwnerID: identity.OwnerID, ConversationID: identity.ConversationID, ContinuityID: identity.ContinuityID, Tool: identity.Tool}
	observationID, err := subagentObservationID(event, options.Platform, identity)
	if err != nil {
		out.Status = "error"
		return out, nil
	}
	out.ObservationID = observationID
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshot, err := control.DelegationStatus(work, store, actor, false)
	if ctx.Err() != nil {
		out.Status = "error"
		return out, ctx.Err()
	}
	if err != nil {
		out.Status = "error"
		return out, nil
	}
	out.Revision = snapshot.Revision
	now := options.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var apply func() (control.ObservationResult, error)
	dispatchEvent := "start"
	if mode == "subagent-start" {
		carrier, carrierErr := subagentCarrier(event)
		if carrierErr != nil {
			out.Status = "error"
			return out, nil
		}
		if carrier == "" {
			return out, nil
		}
		role, resolution, expectedDispatch, matched, resolutionErr := subagentResolution(carrier, options.Platform, snapshot)
		if resolutionErr != nil {
			out.Status = "error"
			return out, nil
		}
		if !matched {
			return out, nil
		}
		apply = func() (control.ObservationResult, error) {
			return control.ObserveHostStart(work, store, actor, snapshot.Revision, control.ObserveOptions{Role: role, Trigger: options.Platform + "-subagent-observed", Resolution: resolution, ObservationID: observationID, ExpectedDispatchID: expectedDispatch}, now)
		}
	} else {
		expectedDispatch := ""
		for _, value := range snapshot.Dispatches {
			if value.Observation.ID == observationID {
				expectedDispatch = value.ID
				break
			}
		}
		if expectedDispatch == "" {
			return out, nil // exact native association only; never guess active ID
		}
		status, statusErr := subagentStopStatus(event)
		if statusErr != nil {
			out.Status = "error"
			return out, nil
		}
		dispatchEvent = status
		apply = func() (control.ObservationResult, error) {
			return control.ObserveHostStop(work, store, actor, snapshot.Revision, observationID, expectedDispatch, status, now)
		}
	}
	if err := fence(); err != nil {
		return out, err
	}
	observationResult, err := apply()
	previous := observationResult.BeforeRevision
	if snapshot.Revision == 0 {
		// Keep the original empty-snapshot attribution boundary even when
		// another first writer publishes this event before our transaction.
		previous = 0
	}
	dispatch := observationResult.Dispatch
	out = subagentRecorded(out, dispatch, previous, observationResult.Revision, err)
	if out.DispatchID != "" {
		out.DispatchEvent = dispatchEvent
	}
	if ctx.Err() != nil {
		out.Status = "error"
		return out, ctx.Err()
	}
	if err != nil {
		out.Status = "error"
		return out, nil
	}
	if out.DispatchID == "" {
		out.Status = "error"
		return out, nil
	}
	out.Status = "observed"
	if mode != "subagent-stop" || dispatch.Observation.Status != "completed" || dispatch.Status != "started" {
		return out, nil
	}
	action := "--complete"
	result := "passed|failed"
	if dispatch.Association == "review-cycle" {
		action, result = "--review-result", "passed|blocker"
	} else if dispatch.Association == "fix-cycle" {
		action = "--fix-complete"
	}
	command := "tenetora delegation " + action + " --dispatch-id " + dispatch.ID + " --result " + result
	command += " --session-id " + actor.SessionID + " --owner-id " + actor.OwnerID
	if actor.ConversationID != "" {
		command += " --conversation-id " + actor.ConversationID
	}
	if actor.ContinuityID != "" {
		command += " --conversation-continuity-id " + actor.ContinuityID
	}
	command += " --tool " + options.Platform
	message := text(options.Language,
		"Tenetora info: the subagent run has ended. Review its result before treating the task as complete. If the result is final, record it with `"+command+"`.",
		"Tenetora 提示：子任务已结束。在将任务视为完成前，请先检查结果。如果结果已最终确定，请使用 `"+command+"` 记录。")
	out.Response.Specific = &SpecificOutput{HookEventName: out.EventName, AdditionalContext: Bound(out.EventName, message, options.Language).Text}
	out.Emit = true
	return out, nil
}

package hook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

type alignmentFence struct {
	ExplicitID, RouteID, Snapshot string
	Observed, Reminder            bool
}

func activeSummaries(summaries []alignment.Summary) []alignment.Summary {
	out := []alignment.Summary{}
	for _, s := range summaries {
		if s.Actionable || s.LifecycleStatus == "open" || slices.Contains([]string{"active", "checkpoint", "paused", "blocked", "awaiting-confirmation"}, s.Status) {
			out = append(out, s)
		}
	}
	return out
}

func alignmentSummaries(ctx context.Context, store *safeio.Store, p Prepared, now time.Time) ([]alignment.Summary, error) {
	if !p.Identity.IdentityPresent {
		return alignment.List(ctx, store, now)
	}
	return alignment.ListOwned(ctx, store, p.Identity.OwnerID, p.Identity.ConversationID, now)
}

func confirmationGuidance(p Prepared, task alignment.Candidate, prompt, lang string) string {
	if task.Status != "awaiting-confirmation" || prompt == "" {
		return ""
	}
	identity := actor(p.Identity)
	revision := strconv.FormatUint(task.Revision, 10)
	eventID := "hook-" + observation.HashValue([]string{p.Root, p.Platform, identity.HostSessionID, identity.OwnerID,
		identity.ConversationID, identity.ContinuityID, task.ID, task.GoalFingerprint, revision, prompt})[:32]
	argv, _ := json.Marshal([]string{"tenetora", "alignment", "--confirm", "--path", p.Root, "--session-id", task.ID,
		"--owner-id", identity.OwnerID, "--host-session-id", identity.HostSessionID, "--conversation-id", identity.ConversationID,
		"--conversation-continuity-id", identity.ContinuityID, "--tool", identity.Tool, "--expected-revision", revision,
		"--confirmation-source", "user-message", "--confirmation-actor-id", identity.OwnerID, "--confirmation-event-id", eventID, "--json"})
	return text(lang,
		"\nIf the current user explicitly confirms the displayed summary, pass this argv to the managed CLI. If they request changes, resume the selected session so it can capture a new summary. The event ID records provenance and is not cryptographic proof of a human actor.\nconfirmation argv: ",
		"\n仅在当前用户明确确认所显示的摘要时，才把以下 argv 交给受管 CLI。用户要求修改时，请恢复所选会话并重新生成摘要。事件 ID 记录可审计来源，无法证明操作者的真实身份。\nconfirmation argv: ") + string(argv)
}

func alignmentState(ctx context.Context, store *safeio.Store, p Prepared, selection alignmentFence, now time.Time) (string, error) {
	inspect, err := alignment.Inspect(ctx, store, now)
	if err != nil {
		return "", err
	}
	if !inspect.Initialized {
		return observation.HashValue(inspect), nil
	}
	summaries, err := alignmentSummaries(ctx, store, p, now)
	if err != nil {
		return "", err
	}
	var selected any
	if selection.ExplicitID != "" {
		selected, err = alignment.Load(ctx, store, selection.ExplicitID)
		if err != nil {
			return "", err
		}
	}
	if selection.RouteID != "" {
		selected, err = alignment.RouteStatus(ctx, store, selection.RouteID, actor(p.Identity), now)
		if err != nil {
			return "", err
		}
	}
	return observation.HashValue(struct {
		Summaries []alignment.Summary
		Selected  any
	}{summaries, selected}), nil
}
func alignmentContext(ctx context.Context, store *safeio.Store, p Prepared, event map[string]any, options Options, prompt string) (string, alignmentFence, error) {
	fence := alignmentFence{}
	if !p.Identity.IdentityPresent && p.Platform != "claude" {
		return "", fence, nil
	}
	fence.Observed = true
	inspection, err := alignment.Inspect(ctx, store, options.Now)
	if err != nil {
		return "", fence, err
	}
	if !inspection.Initialized {
		fence.Snapshot = observation.HashValue(inspection)
		return "", fence, nil
	}
	summaries, err := alignmentSummaries(ctx, store, p, options.Now)
	if err != nil {
		return "", fence, err
	}
	explicit := strings.TrimSpace(options.Environment["TENETORA_ALIGNMENT_SESSION_ID"])
	if explicit != "" && p.Identity.IdentityPresent {
		selected, err := alignment.Load(ctx, store, explicit)
		if err != nil {
			return "", fence, err
		}
		// The selected task is checked with its actual frozen goal and risk. A
		// current pointer/host session/one candidate cannot silently select a task.
		guard, err := alignment.CheckGuard(ctx, store, alignment.GuardRequest{ID: explicit, Actor: actor(p.Identity), Goal: selected.Goal, RiskLevel: selected.RiskLevel}, options.Now)
		if err != nil {
			return "", fence, err
		}
		if guard.Code == "alignment-identity-mismatch" {
			return "", fence, errors.New("selected alignment belongs to another conversation")
		}
		fence.ExplicitID = explicit
		fence.Snapshot, err = alignmentState(ctx, store, p, fence, options.Now)
		if err != nil {
			return "", fence, err
		}
		context := text(options.Language, "# Active Tenetora alignment session\n", "# 活动中的 Tenetora 对齐会话\n") + fmt.Sprintf("- session: %s; status: %s; guard: %s\n- goal: %s\n", selected.ID, selected.Status, guard.Code, selected.Goal)
		context += text(options.Language, "Inspect this exact owner-bound session before the next question. Awaiting confirmation requires an explicit current user confirmation; checkpoints require a bounded next choice; paused/blocked sessions resume only on the current user's request. This is context, not authorization or automatic implementation.", "提出下一问题前检查这个确切的 owner 绑定会话。等待确认时必须取得当前用户明确确认；检查点需要有界选择；暂停或阻塞仅在当前用户请求后恢复。这是上下文，不是授权，也不会自动实现。")
		if options.Now.Before(selected.ExpiresAt) {
			context += confirmationGuidance(p, alignment.Candidate{ID: selected.ID, Status: selected.Status, GoalFingerprint: selected.GoalFingerprint, Revision: selected.Revision}, prompt, options.Language)
		}
		return context, fence, nil
	}
	active := activeSummaries(summaries)
	owned := false
	expired := false
	for _, summary := range active {
		if summary.OwnerID == p.Identity.OwnerID && summary.Goal != "" {
			owned = owned || summary.LifecycleStatus == "open" || slices.Contains([]string{"active", "checkpoint", "paused", "blocked", "awaiting-confirmation"}, summary.Status)
			expired = expired || summary.ExpiredFromStatus == "awaiting-confirmation"
		}
	}
	context := ""
	if owned {
		request, err := alignment.CreateRoute(ctx, store, prompt, actor(p.Identity), options.Now)
		if err != nil {
			return "", fence, err
		}
		fence.RouteID = request.ID
		if request.SelectedID != "" {
			selected, err := alignment.ResolveRoute(ctx, store, request.ID, prompt, actor(p.Identity), options.Now)
			if err != nil {
				return "", fence, err
			}
			context = text(options.Language, "# Tenetora selected alignment context\n", "# Tenetora 已选择的对齐上下文\n") + fmt.Sprintf("- goal: %s\n- session: %s\n", selected.Selected.Goal, selected.Selected.ID) + text(options.Language, "Selected only for this current user turn; this is not approval. All high-risk guards remain required.", "仅为当前用户轮次选择；这不是批准，所有高风险 guard 仍必须执行。")
			context += confirmationGuidance(p, selected.Selected, prompt, options.Language)
		} else {
			// Host identity may come entirely from the Hook event. Supply all
			// bound arguments explicitly, without relying on terminal variables
			// or platform-specific shell quoting of the selected project path.
			argv, err := json.Marshal([]string{"tenetora", "alignment-route", "--select", "--request-id", request.ID, "--session-id", "<task>", "--path", store.Path(), "--owner-id", p.Identity.OwnerID, "--conversation-id", p.Identity.ConversationID, "--conversation-continuity-id", p.Identity.ContinuityID, "--tool", p.Identity.Tool, "--json"})
			if err != nil {
				return "", fence, err
			}
			context = text(options.Language, "# Tenetora alignment selection required\nDo not inherit a goal automatically. Use tenetora alignment-route --select with this exact argv; replace <task> with one matching candidate ID. The explicit project and identity arguments are required even when terminal variables are empty.\n", "# Tenetora 需要选择对齐目标\n不得自动继承目标。请使用下列完整 argv 执行 tenetora alignment-route --select，仅将 <task> 替换为匹配的候选 ID。终端变量为空时也必须保留显式项目与身份参数。\n") + "argv: " + string(argv)
			for _, candidate := range request.Candidates {
				context += fmt.Sprintf("\n- %s: %s (%s)", candidate.ID, candidate.Goal, candidate.Status)
			}
		}
	} else if expired {
		fence.Reminder = true
		context = text(options.Language, "# Tenetora confirmation wait expired\nInspect the expired task before asking the user to resume or replace it. Require a new explicit confirmation against the current revision.", "# Tenetora 等待确认已过期\n请先检查过期任务，再请用户决定恢复或替换任务。确认时须明确核对当前修订。")
	} else if len(active) > 0 {
		fence.Reminder = true
		context = text(options.Language, "# Tenetora alignment conflict\nThis conversation has no selected task. Inspect tenetora alignment --list --json for a candidate session within the current owner's scope. Ask the user which goal to continue before inheriting or changing any goal.", "# Tenetora 对齐冲突\n当前对话没有选择任务。请使用 tenetora alignment --list --json 检查当前 owner 范围内的候选会话，询问用户要继续的目标。")
	}
	fence.Snapshot, err = alignmentState(ctx, store, p, fence, options.Now)
	return context, fence, err
}

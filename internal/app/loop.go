package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/statepublication"
)

func firstLoopEnv(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

func runLoop(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora loop-state", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	write := flags.Bool("write", false, "Write control metadata / 写入控制元数据")
	reset := flags.Bool("reset", false, "Reset owned state; requires --write / 重置自有状态，需要 --write")
	adopt := flags.Bool("adopt-legacy", false, "Legacy adoption is unsupported / 不接管旧协议")
	session := flags.String("session-id", firstLoopEnv("TENETORA_SESSION_ID", "TENETORA_HOST_SESSION_ID"), "Host execution session; not alignment ID / 宿主执行会话")
	owner := flags.String("owner-id", firstLoopEnv("TENETORA_OWNER_ID", "TENETORA_ALIGNMENT_OWNER_ID", "TENETORA_HOST_OWNER_ID"), "Owner identity / owner 身份")
	conversation := flags.String("conversation-id", firstLoopEnv("TENETORA_CONVERSATION_ID", "TENETORA_HOST_CONVERSATION_ID"), "Logical conversation / 宿主对话")
	continuity := flags.String("conversation-continuity-id", firstLoopEnv("TENETORA_CONVERSATION_CONTINUITY_ID", "TENETORA_HOST_CONVERSATION_CONTINUITY_ID"), "Stable conversation continuity / 宿主连续性")
	toolValue := firstLoopEnv("TENETORA_TOOL", "TENETORA_HOOK_PLATFORM")
	if toolValue == "" {
		toolValue = "unknown"
	}
	tool := flags.String("tool", toolValue, "Host tool / 宿主工具")
	status := flags.String("status", "", "idle, active, blocked or done")
	goal := flags.String("goal", "", "Explicit current goal / 明确的当前目标")
	latestStep := flags.String("latest-step", "", "Latest executed step / 最近步骤")
	latestVerification := flags.String("latest-verification", "", "Latest verification summary / 最近验证摘要")
	nextPrompt := flags.String("next-prompt", "", "Continuation hint / 继续提示")
	blocker := flags.String("blocker", "", "Current blocker / 当前阻断")
	clearBlocker := flags.Bool("clear-blocker", false, "Clear blocker / 清空阻断")
	expected := flags.Uint64("expected-revision", 0, "Reject stale control writes / 拒绝过期修订")
	alignmentProof := flags.String("alignment-proof", "", "Current Go alignment guard proof / 当前 Go 对齐凭证")
	alignmentID := flags.String("alignment-id", "", "Go task alignment ID for metadata binding / 元数据绑定的 Go 目标 ID")
	handoff := flags.String("handoff-sha256", "", "Exact Go handoff hash / Go handoff 精确摘要")
	var criteria, notes alignmentStrings
	flags.Var(&criteria, "exit-criteria", "Repeatable exit criterion / 可重复退出条件")
	flags.Var(&notes, "note", "Repeatable bounded note / 可重复简要备注")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		_, err := fmt.Fprintln(stdout, localized(lang, "tenetora loop-state [--write [--reset] [--status idle|active|blocked|done] [--goal <goal>] [--expected-revision <revision>] [--alignment-id <task> --alignment-proof <Go-proof>]] [--session-id <host-session>] [--owner-id <owner>] [--conversation-continuity-id <continuity>] [--json]\nMetadata only: no work, agent dispatch or background execution is started. Python state and proofs are not adopted.", "tenetora loop-state [--write [--reset] [--status idle|active|blocked|done] [--goal <目标>] [--expected-revision <修订>] [--alignment-id <任务> --alignment-proof <Go凭证>]] [--session-id <宿主会话>] [--owner-id <owner>] [--conversation-continuity-id <连续性>] [--json]\n仅记录元数据，不会启动工作、派发代理或后台执行；不接管 Python 状态和凭证。"))
		if err != nil {
			return 1
		}
		return 0
	}
	touched := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { touched[f.Name] = true })
	updates := false
	for _, name := range []string{"reset", "status", "goal", "latest-step", "latest-verification", "next-prompt", "blocker", "clear-blocker", "exit-criteria", "note", "alignment-id", "handoff-sha256", "alignment-proof"} {
		updates = updates || touched[name]
	}
	if flags.NArg() != 0 || (!*write && updates) {
		fmt.Fprintln(stderr, "Loop updates require --write. / 修改 loop 状态需要 --write。")
		return 2
	}
	if *adopt || strings.HasPrefix(*alignmentProof, "ah-align-") {
		fmt.Fprintln(stderr, localized(lang, "Python loop/proofs are not adopted. A handoff binding never authorizes execution.", "不接管 Python loop 或凭证。handoff 元数据绑定不授予执行权限。"))
		return 1
	}
	store, err := safeio.Open(*root)
	if err != nil {
		fmt.Fprintln(stderr, "Project root is unavailable. / 项目根不可用。")
		return 1
	}
	defer store.Close()
	actor := control.Identity{SessionID: *session, OwnerID: *owner, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}
	output := map[string]any{"format": "tenetora-go-loop-response-v1", "authorization_eligible": false, "spawns_agents": false, "background_execution": false, "limitations": []string{"metadata-and-decision-alignment-only", "no-operation-permission"}}
	if *write {
		change := control.LoopChange{Reset: *reset, Status: *status, ClearBlocker: *clearBlocker, Notes: []string(notes), AlignmentID: *alignmentID, HandoffSHA256: *handoff, AlignmentProof: *alignmentProof}
		if touched["goal"] {
			change.Goal = goal
		}
		if touched["latest-step"] {
			change.LatestStep = latestStep
		}
		if touched["latest-verification"] {
			change.LatestVerification = latestVerification
		}
		if touched["next-prompt"] {
			change.NextPrompt = nextPrompt
		}
		if touched["blocker"] {
			change.Blocker = blocker
		}
		if touched["exit-criteria"] {
			change.ExitCriteria = []string(criteria)
		}
		var value control.Record
		value, err = control.Write(ctx, store, actor, *expected, change, time.Now().UTC())
		if previous, ok := statepublication.RecoveryResultFromError(err); ok {
			// Recovery of A failed before request B reached authorization and
			// mutation. Its physical facts are not B's state/commit result.
			output["operation_committed"] = false
			output["current_action_started"] = false
			output["prior_recovery"] = map[string]any{"publication": previous.Publication, "intent_sha256": previous.IntentSHA, "domain_fact_committed": previous.FactCommitted, "domain_fact_durable": previous.FactDurable}
		} else {
			publication, publicationError := safeio.FixedOutcomeFromError(err)
			if domainResult, ok := statepublication.ResultFromError(err); ok {
				publication = domainResult.Publication
				publicationError = true
				output["domain_fact_committed"] = domainResult.FactCommitted
				output["domain_fact_durable"] = domainResult.FactDurable
				output["state_authority_pending"] = !domainResult.FactDurable
			}
			committed := err == nil || publicationError && publication.Committed
			output["operation_committed"] = committed
			if publicationError {
				output["publication"] = publication
			}
			if committed {
				output["status"] = value.Loop.Status
				output["state"] = map[string]any{"root_fingerprint": value.RootFingerprint, "revision": value.Revision, "loop": value.Loop, "review_cycle": value.Review}
				output["stop_required"] = value.Loop.SameBlockerCount >= 2
				if err == nil {
					automaticReports(ctx, store, actor, output)
				}
			}
		}

	} else {
		var value control.View
		value, err = control.Read(ctx, store, actor, time.Now().UTC())
		if err == nil {
			output["status"] = value.Status
			output["view"] = value
		}
	}
	code := 0
	if warning, ok := output["maintenance_warning"].(string); ok {
		fmt.Fprintln(stderr, warning)
	}
	if err != nil {
		output["status"] = "error"
		output["message"] = err.Error()
		code = 1
	}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(output) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintln(stdout, output["status"]); err != nil {
			return 1
		}
		if code != 0 {
			fmt.Fprintln(stderr, output["message"])
		}
	}
	return code
}

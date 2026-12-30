package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func runDelegation(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora delegation", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	for _, name := range []string{"list-roles", "status", "render-prompt", "start", "complete", "unavailable", "review-start", "review-rebind", "review-result", "fix-start", "fix-complete", "observe-start", "observe-stop", "cleanup"} {
		flags.Bool(name, false, "Delegation metadata action / 派发元数据动作")
	}
	help := flags.Bool("help", false, "Show help / 显示帮助")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	all := flags.Bool("all-sessions", false, "Explicit administrative metadata listing / 显式列出所有会话元数据")
	role := flags.String("role", "", "Portable role / 可移植角色")
	trigger := flags.String("trigger", "manual", "Bounded trigger / 简要触发原因")
	assignment := flags.String("assignment", "", "Bounded role assignment / 有界角色任务")
	mode := flags.String("resolution-mode", "unspecified", "Carrier resolution / 角色载体解析")
	hostTool := flags.String("host-tool", "unknown", "Declared host carrier tool / 声明的宿主工具")
	hostAgent := flags.String("host-agent", "", "Declared host agent / 声明的宿主代理")
	isolation := flags.String("isolation-level", "unknown", "Declared isolation / 声明的隔离级别")
	session := flags.String("session-id", firstLoopEnv("TENETORA_SESSION_ID", "TENETORA_HOST_SESSION_ID"), "Host session / 宿主会话")
	owner := flags.String("owner-id", firstLoopEnv("TENETORA_OWNER_ID", "TENETORA_ALIGNMENT_OWNER_ID", "TENETORA_HOST_OWNER_ID"), "Owner identity / owner 身份")
	conversation := flags.String("conversation-id", firstLoopEnv("TENETORA_CONVERSATION_ID", "TENETORA_HOST_CONVERSATION_ID"), "Conversation / 宿主对话")
	continuity := flags.String("conversation-continuity-id", firstLoopEnv("TENETORA_CONVERSATION_CONTINUITY_ID", "TENETORA_HOST_CONVERSATION_CONTINUITY_ID"), "Continuity / 宿主连续性")
	toolValue := firstLoopEnv("TENETORA_TOOL", "TENETORA_HOOK_PLATFORM")
	if toolValue == "" {
		toolValue = "unknown"
	}
	tool := flags.String("tool", toolValue, "Calling tool / 调用工具")
	dispatchID := flags.String("dispatch-id", "", "Native dispatch ID / 原生派发记录 ID")
	expected := flags.Uint64("expected-revision", 0, "Reject stale control state / 拒绝过期控制状态")
	result := flags.String("result", "", "passed or failed / passed 或 failed")
	reason := flags.String("reason", "", "Bounded unavailable/failure reason / 不可用或失败原因")
	reportFile := flags.String("report-file", "", "Project-relative report file / 项目相对报告文件")
	reportText := flags.String("report-text", "", "Bounded report body / 有界报告正文")
	finding := flags.String("finding-outcome", "not-recorded", "Review finding outcome / 审查问题结论")
	regression := flags.String("fix-regression", "not-recorded", "Follow-up fix status / 修复复验状态")
	verification := flags.String("verification-status", "not-recorded", "Declared verification result / 声明的验证结果")
	command := flags.String("verification-command", "", "Only digest/length will be persisted / 仅保存摘要和长度")
	gitPath := flags.String("git-path", "", "Project-relative reviewed repository; omitted rebind keeps prior repository / 项目相对审查仓库；重绑定省略时沿用原仓库")
	subjectKind := flags.String("subject-kind", "auto", "auto, index or head / Git 审查对象")
	blocker := flags.String("blocker", "", "Stable review blocker / 稳定的审查阻断摘要")
	var scopes alignmentStrings
	flags.Var(&scopes, "review-scope", "Repeatable Git-relative review scope / 可重复的 Git 相对审查范围")
	var debtIDs alignmentStrings
	flags.Var(&debtIDs, "resolve-review-debt", "Explicit unavailable-review debt ID / 显式清偿不可用审查债务 ID")
	observationID := flags.String("observation-id", "", "Anonymous reported host lifecycle ID / 匿名宿主生命周期报告 ID")
	executionStatus := flags.String("execution-status", "", "completed, failed or cancelled; never a review result / 生命周期结束状态，不是审查结论")
	apply := flags.Bool("apply", false, "Apply owner-scoped report cleanup; default is a read-only plan / 应用当前owner报告清理，默认只读预览")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		_, err := fmt.Fprintln(stdout, localized(lang, "tenetora delegation --list-roles|--status|--render-prompt|--start|--complete|--unavailable|--review-start|--review-rebind|--review-result|--fix-start|--fix-complete|--observe-start|--observe-stop [--role <role>] [--session-id <host-session>] [--owner-id <owner>] [--dispatch-id <id>] [--json]\nRecords declared metadata only; no worker is spawned or authorized. Reviews bind Git index/head objects or a local unbound context without Git metadata, with at most three reviews and two repairs. Scoped rebind requires a fresh result; review debt survives loop resets. Reported host lifecycle is recorded separately from semantic results. Owner-scoped report maintenance runs after primary writes; guard authorization is a separate capability.", "tenetora delegation --list-roles|--status|--render-prompt|--start|--complete|--unavailable|--review-start|--review-rebind|--review-result|--fix-start|--fix-complete|--observe-start|--observe-stop [--role <角色>] [--session-id <宿主会话>] [--owner-id <owner>] [--dispatch-id <ID>] [--json]\n仅记录声明元数据，不派发代理或授予权限；绑定 Git 暂存区/HEAD，或无Git元数据的本地unbound上下文，最多三轮审查、两轮修复。范围重绑定要求新的审查结果，审查债务跨 loop 重置保留；宿主生命周期报告与审查结论分开记录；主写入后执行owner报告维护；guard授权为独立能力。"))
		if err != nil {
			return 1
		}
		return 0
	}
	selected := ""
	count := 0
	touched := map[string]bool{}
	flags.Visit(func(f *flag.Flag) {
		touched[f.Name] = true
		switch f.Name {
		case "list-roles", "status", "render-prompt", "start", "complete", "unavailable", "review-start", "review-rebind", "review-result", "fix-start", "fix-complete", "observe-start", "observe-stop", "cleanup":
			selected = f.Name
			count++
		}
	})
	if count == 0 {
		selected = "status"
	} else if count != 1 || flags.Lookup(selected).Value.String() != "true" {
		fmt.Fprintln(stderr, "Select one enabled delegation action. / 请选择一个启用的派发动作。")
		return 2
	}
	if flags.NArg() != 0 || (*all && selected != "status") || (touched["report-file"] && *reportFile == "") {
		fmt.Fprintln(stderr, "Invalid delegation option combination. / 派发选项组合无效。")
		return 2
	}
	if touched["apply"] && selected != "cleanup" {
		fmt.Fprintln(stderr, "--apply is only valid for report cleanup. / --apply 仅适用于报告清理。")
		return 2
	}
	if (touched["git-path"] && selected != "review-start" && selected != "review-rebind") || ((touched["subject-kind"] || touched["review-scope"]) && selected != "review-start") || (touched["resolve-review-debt"] && selected != "review-result") || (touched["blocker"] && selected != "review-result") || (selected == "review-result" && touched["reason"]) || (selected == "review-start" && *role != "" && *role != "code-reviewer") || (selected == "fix-start" && *role != "" && *role != "implementer") {
		fmt.Fprintln(stderr, "Review options do not match the selected action. / 审查参数与所选动作不匹配。")
		return 2
	}
	observing := selected == "observe-start" || selected == "observe-stop"
	if (touched["observation-id"] && !observing) || (touched["execution-status"] && selected != "observe-stop") || (observing && (touched["report-file"] || touched["report-text"] || touched["result"] || touched["verification-command"] || touched["verification-status"] || touched["finding-outcome"] || touched["fix-regression"])) {
		fmt.Fprintln(stderr, "Lifecycle observations cannot carry semantic results or report bodies. / 生命周期观测不能携带审查结论或报告正文。")
		return 2
	}
	store, err := safeio.Open(*root)
	if err != nil {
		fmt.Fprintln(stderr, "Project root is unavailable. / 项目根不可用。")
		return 1
	}
	defer store.Close()
	actor := control.Identity{SessionID: *session, OwnerID: *owner, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}
	resolution := control.Resolution{Mode: *mode, HostTool: *hostTool, HostAgent: *hostAgent, Isolation: *isolation}
	output := map[string]any{"format": "tenetora-go-delegation-response-v1", "spawns_agents": false, "authorization_eligible": false, "result_assurance": "declared-metadata", "limitations": []string{"guard-consumption-not-yet-implemented", "reported-lifecycle-is-not-attested-execution-or-review-proof"}}
	switch selected {
	case "list-roles":
		output["status"] = "roles"
		output["roles"] = control.Roles()
	case "render-prompt":
		var value control.RenderedRole
		value, err = control.RenderRole(store, *role, *assignment, resolution)
		if err == nil {
			output["status"] = "rendered"
			output["rendered"] = value
		}
	case "status":
		var value control.DelegationSnapshot
		value, err = control.DelegationStatus(ctx, store, actor, *all)
		if err == nil {
			output["status"] = "status"
			output["dispatches"] = value.Dispatches
			output["review_cycle"] = value.Review
			output["review_debts"] = value.Debts
			output["reports"] = value.Reports
			output["revision"] = value.Revision
		}
	case "cleanup":
		var value control.ReportMaintenance
		value, err = control.MaintainReports(ctx, store, actor, *expected, control.ReportOptions{Apply: *apply}, time.Now().UTC())
		if err == nil {
			output["status"] = value.Status
			output["report_maintenance"] = value
			output["scope"] = "owner"
			output["revision"] = value.Revision
		}
	case "start":
		var value control.Dispatch
		var revision uint64
		value, revision, err = control.StartDispatch(ctx, store, actor, *expected, control.StartOptions{Role: *role, Trigger: *trigger, Resolution: resolution}, time.Now().UTC())
		if err == nil {
			output["status"] = "started"
			output["dispatch"] = value
			output["revision"] = revision
		}
	case "review-start":
		var value control.Dispatch
		var revision uint64
		value, revision, err = control.StartReview(ctx, store, actor, *expected, control.ReviewOptions{ProjectRoot: *root, GitPath: *gitPath, Kind: *subjectKind, Scopes: []string(scopes), Trigger: *trigger, Resolution: resolution}, time.Now().UTC())
		if err == nil {
			output["status"] = "started"
			output["dispatch"] = value
			output["revision"] = revision
		}
	case "fix-start":
		var value control.Dispatch
		var revision uint64
		value, revision, err = control.StartFix(ctx, store, actor, *dispatchID, *expected, resolution, time.Now().UTC())
		if err == nil {
			output["status"] = "started"
			output["dispatch"] = value
			output["revision"] = revision
		}
	case "review-rebind":
		var value control.Dispatch
		var revision uint64
		value, revision, err = control.RebindReview(ctx, store, actor, *expected, *root, *gitPath, *trigger, time.Now().UTC())
		if err == nil {
			output["status"] = "started"
			output["dispatch"] = value
			output["revision"] = revision
		}
	case "observe-start", "observe-stop":
		var value control.Dispatch
		var revision uint64
		if selected == "observe-start" {
			value, revision, err = control.ObserveStart(ctx, store, actor, *expected, control.ObserveOptions{Role: *role, Trigger: *trigger, Resolution: resolution, ObservationID: *observationID, ExpectedDispatchID: *dispatchID}, time.Now().UTC())
		} else {
			value, revision, err = control.ObserveStop(ctx, store, actor, *expected, *observationID, *dispatchID, *executionStatus, time.Now().UTC())
		}
		if err == nil {
			output["status"] = value.Status
			output["lifecycle_status"] = value.Observation.Status
			output["dispatch"] = value
			output["revision"] = revision
			output["observation_assurance"] = "reported-host-lifecycle"
		}
	case "complete", "unavailable", "review-result", "fix-complete":
		options := control.FinishOptions{Result: *result, Reason: *reason, ReportFile: *reportFile, FindingOutcome: *finding, FixRegression: *regression, VerificationStatus: *verification, VerificationCommand: *command, ResolveDebtIDs: []string(debtIDs)}
		if touched["report-text"] {
			options.ReportText = reportText
		}
		if selected == "unavailable" {
			options.Result = "unavailable"
		}
		if selected == "review-result" {
			options.Reason = *blocker
		}
		var value control.Dispatch
		var revision uint64
		cycleAction := selected == "review-result" || selected == "fix-complete"
		if selected == "unavailable" {
			snapshot, queryErr := control.DelegationStatus(ctx, store, actor, false)
			if queryErr != nil {
				err = queryErr
				break
			}
			for _, dispatch := range snapshot.Dispatches {
				if dispatch.ID == *dispatchID {
					cycleAction = dispatch.Association == "review-cycle" || dispatch.Association == "fix-cycle"
				}
			}
		}
		if cycleAction {
			value, revision, err = control.FinishReviewCycle(ctx, store, actor, *dispatchID, *expected, *root, selected, options, time.Now().UTC())
		} else {
			value, revision, err = control.FinishDispatch(ctx, store, actor, *dispatchID, *expected, options, time.Now().UTC())
		}
		if err == nil {
			output["status"] = value.Status
			output["dispatch"] = value
			output["revision"] = revision
		}
	}
	if err == nil {
		switch selected {
		case "start", "complete", "unavailable", "review-start", "review-rebind", "review-result", "fix-start", "fix-complete":
			automaticReports(ctx, store, actor, output)
		}
	}
	code := 0
	if err != nil {
		code = 1
		output["status"] = "error"
		output["message"] = err.Error()
	}
	if selected == "cleanup" && output["status"] == "partial" {
		code = 1
		output["message"] = localized(lang, "Some report files were modified or require recovery and have been preserved.", "部分报告已被修改或仍需恢复，相关文件已保留。")
	}
	if warning, ok := output["maintenance_warning"].(string); ok {
		fmt.Fprintln(stderr, warning)
	}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(output) != nil {
			return 1
		}
	} else if code == 0 && selected == "render-prompt" {
		value := output["rendered"].(control.RenderedRole)
		if _, err := fmt.Fprintln(stdout, value.Prompt); err != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintln(stdout, output["status"]); err != nil {
			return 1
		}
		if code != 0 {
			fmt.Fprintln(stderr, output["message"])
		} else if selected == "list-roles" {
			for _, role := range output["roles"].([]control.Role) {
				if _, err := fmt.Fprintf(stdout, "%s: %s\n", role.Name, role.Description); err != nil {
					return 1
				}
			}
		} else if selected == "status" {
			for _, dispatch := range output["dispatches"].([]control.Dispatch) {
				if _, err := fmt.Fprintf(stdout, "%s %s %s %s\n", dispatch.ID, dispatch.Role, dispatch.Status, dispatch.Resolution.ContractStatus); err != nil {
					return 1
				}
			}
		} else if value, ok := output["dispatch"].(control.Dispatch); ok {
			if _, err := fmt.Fprintln(stdout, value.ID); err != nil {
				return 1
			}
		}
	}
	return code
}

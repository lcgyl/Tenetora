package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/commitguard"
	"github.com/lcgyl/tenetora/internal/guardrails"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
	"github.com/lcgyl/tenetora/internal/verification"
)

func operationError(stdout, stderr io.Writer, jsonOutput bool, err error) int {
	if jsonOutput {
		json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": err.Error()})
	} else {
		fmt.Fprintln(stderr, err.Error())
	}
	return 1
}

func recordFinalizedGuard(ctx context.Context, root, kind, action, status string, evaluated bool) observation.Outcome {
	if status != "pass" && status != "error" {
		status = "fail"
	}
	if !evaluated {
		status = "error"
	}
	fact := &observation.Guard{Action: action, Status: status, Evaluated: evaluated}
	store, err := safeio.Open(root)
	if err != nil {
		return observation.Outcome{Status: "not-applicable"}
	}
	defer store.Close()
	activity, _ := observation.Record(ctx, store, observation.Event{Type: "guard-action", Source: observation.QuerySource(kind, fact, "", ""), QueryFinalized: true, Guard: fact})
	return activity
}

// The selected-input collector and scan are the existing implementations. This
// finalized CLI path adds only safe ordinary outcome metadata, never captures
// raw stdout/input to reconstruct a decision or changes the selected-FS rules.
func runObservedExternalInput(ctx context.Context, root string, texts, files []string, useStdin bool, label, lang string, jsonOutput bool, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	inputs, err := collectExternal(ctx, texts, files, useStdin, label, stdin)
	if err != nil {
		activity := recordFinalizedGuard(ctx, root, "prompt-guard", "external-input", "error", false)
		if jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": inputguard.RedactOutput(err.Error()), "activity": activity})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	result, err := inputguard.Scan(inputs)
	if err != nil {
		activity := recordFinalizedGuard(ctx, root, "prompt-guard", "external-input", "error", false)
		if jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": inputguard.RedactOutput(err.Error()), "activity": activity})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	if err := ctx.Err(); err != nil {
		return operationError(stdout, stderr, jsonOutput, err)
	}
	activity := recordFinalizedGuard(ctx, root, "prompt-guard", "external-input", result.Status, true)
	if jsonOutput {
		fields := map[string]any{}
		raw, _ := json.Marshal(result)
		json.Unmarshal(raw, &fields)
		fields["activity"] = activity
		err = json.NewEncoder(stdout).Encode(fields)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "External input check", "外部输入检查"), result.Status)
		for _, finding := range result.Findings {
			if err != nil {
				break
			}
			_, err = fmt.Fprintf(stdout, "- %s %s %s:%d\n  %s\n", finding.Severity, finding.Type, finding.Source, finding.Line, finding.Snippet)
		}
	}
	if err != nil || result.Status != "pass" {
		return 1
	}
	return 0
}

func runVerify(ctx context.Context, args []string, lang string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, err := fmt.Fprintln(stdout, "tenetora verify run --owner-id <owner> [--path <project>] [--timeout <seconds>] [--json] -- <argv>\ntenetora verify fingerprint [--path <project>] --json")
		if err != nil {
			return 1
		}
		return 0
	}
	if len(args) != 0 && args[0] == "fingerprint" {
		return runVerificationFingerprint(ctx, args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(stderr, "tenetora verify run --owner-id <owner> [--path <project>] [--timeout <seconds>] [--json] -- <argv>")
		fmt.Fprintln(stderr, "tenetora verify fingerprint [--path <project>] --json")
		return 2
	}
	flags := flag.NewFlagSet("tenetora verify run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project Git worktree root / 项目仓库根目录")
	flags.StringVar(root, "p", ".", "Project Git worktree root / 项目仓库根目录")
	owner := flags.String("owner-id", "", "Explicit execution owner / 明确的执行归属")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	timeout := flags.Float64("timeout", 600, "Process timeout in seconds / 进程超时秒数")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	commandText := flags.String("command", "", "POSIX command text parsed as argv; no implicit shell / 解析命令文本，不隐式启用shell")
	var scopes alignmentStrings
	flags.Var(&scopes, "scope", "Repeatable project-relative verification scope / 可重复的验证范围")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora verify run --owner-id <owner> [--path <project>] [--scope <relative-path>] [--json] (--command <POSIX-text> | -- <argv>)")
		return 0
	}
	if *timeout <= 0 || *timeout > 86400 || math.IsNaN(*timeout) || math.IsInf(*timeout, 0) {
		fmt.Fprintln(stderr, localized(lang, "Invalid timeout.", "超时值无效。"))
		return 2
	}
	commandSet := false
	flags.Visit(func(flag *flag.Flag) {
		if flag.Name == "command" {
			commandSet = true
		}
	})
	argv := flags.Args()
	if commandSet && len(argv) > 0 || !commandSet && len(argv) == 0 || commandSet && *commandText == "" {
		fmt.Fprintln(stderr, "Supply exactly one command text or argv. / 命令文本与argv必须且只能提供一个。")
		return 2
	}
	if commandSet {
		parsed, err := verification.ParseCommand(*commandText)
		if err != nil {
			return operationError(stdout, stderr, *jsonOutput, err)
		}
		argv = parsed
	}
	result, err := verification.ExecuteScoped(ctx, *root, *owner, argv, []string(scopes), time.Duration(*timeout*float64(time.Second)), stdin)
	if err != nil {
		if result.RunID != "" {
			if *jsonOutput {
				fields := map[string]any{}
				raw, _ := json.Marshal(result)
				json.Unmarshal(raw, &fields)
				fields["error"] = inputguard.RedactOutput(err.Error())
				json.NewEncoder(stdout).Encode(fields)
			} else {
				fmt.Fprintf(stderr, "%s: %s\n%s\n%s\n", localized(lang, "Verification evidence unavailable", "验证证据不可用"), result.Status, result.ExecutionReceipt, inputguard.RedactOutput(err.Error()))
				fmt.Fprintf(stderr, "%s: %s; process=%s; exit=%d; tree-clean=%t; evidence-available=%t\n", localized(lang, "Verification attempt", "验证尝试"), result.RunID, result.ProcessStatus, result.ExitCode, result.ProcessTreeClean, result.EvidenceAvailable)
			}
			return 1
		}
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	if *jsonOutput {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s\n%s\n", localized(lang, "Verification", "验证"), result.Status, result.ExecutionReceipt); err != nil {
			return 1
		}
		if _, err := fmt.Fprintf(stdout, "stdout: %s\nstderr: %s\n", result.Logs.Stdout.Path, result.Logs.Stderr.Path); err != nil {
			return 1
		}
	}
	if result.Status == "passed" {
		return 0
	}
	if result.ExitCode > 0 && result.ExitCode < 126 {
		return result.ExitCode
	}
	return 1
}

func runGuard(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora guard", flag.ContinueOnError)
	flags.SetOutput(stderr)
	action := flags.String("action", "", "Guard action / guard 动作")
	kind := flags.String("claim-kind", "partial-verification", "partial-verification, completion, failed or blocked")
	checkOnly := flags.Bool("check-proof-only", false, "Read a Go claim or observed receipt without publishing / 只读复查 Go claim 或观察收据")
	receipt := flags.String("execution-receipt", "", "Project-relative Go receipt / 项目相对 Go 收据路径")
	owner := flags.String("owner-id", "", "Explicit owner / 明确归属")
	root := flags.String("path", ".", "Project Git worktree root / 项目仓库根目录")
	flags.StringVar(root, "p", ".", "Project Git worktree root / 项目仓库根目录")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	alignmentID := flags.String("alignment-id", "", "Explicit Go task alignment ID / 明确的 Go 任务对齐 ID")
	hostSession := flags.String("session-id", firstLoopEnv("TENETORA_SESSION_ID", "TENETORA_HOST_SESSION_ID"), "Host execution session, not task ID / 宿主执行会话，不是任务 ID")
	conversation := flags.String("conversation-id", firstLoopEnv("TENETORA_CONVERSATION_ID", "TENETORA_HOST_CONVERSATION_ID"), "Logical conversation / 逻辑对话")
	continuity := flags.String("conversation-continuity-id", firstLoopEnv("TENETORA_CONVERSATION_CONTINUITY_ID", "TENETORA_HOST_CONVERSATION_CONTINUITY_ID"), "Stable conversation continuity / 稳定对话连续性")
	toolValue := firstLoopEnv("TENETORA_TOOL", "TENETORA_HOOK_PLATFORM")
	if toolValue == "" {
		toolValue = "unknown"
	}
	tool := flags.String("tool", toolValue, "Host tool / 宿主工具")
	provider := flags.String("provider", "", "Declared provider; lookup uses returned canonical value / 声明提供商；查询使用返回的规范值，不授予身份权限")
	model := flags.String("model", "", "Declared model; lookup uses returned canonical value / 声明模型；查询使用返回的规范值，不授予身份权限")
	goal := flags.String("goal", "", "Current explicit goal / 明确的当前目标")
	risk := flags.String("risk-level", "", "low, medium or high")
	var scope, nonGoals, criteria alignmentStrings
	flags.Var(&scope, "scope", "Repeatable goal scope item / 可重复的目标范围项")
	flags.Var(&nonGoals, "non-goal", "Repeatable goal exclusion / 可重复的非目标项")
	flags.Var(&criteria, "acceptance-criterion", "Repeatable acceptance criterion / 可重复的验收条件")
	verificationCommand := flags.String("verification-command", "", "Exact declared command text; not executed / 已执行命令的精确声明文本，不执行命令")
	verificationStatus := flags.String("verification-status", "", "Explicit passed, failed, blocked or skipped / 明确声明验证结果")
	expectedCommand := flags.String("expected-verification-command", "", "Expected exact declaration command / 预期的精确声明命令")
	claimProof := flags.String("claim-proof", "", "Explicit new Go claim ID; omitted reads latest matching record / Go claim ID，省略则读取匹配的最近记录")
	resumeCompletion := flags.Bool("resume-completion", false, "Recover the same exact completion candidate/commit / 恢复同一完成候选或提交")
	attempt := flags.String("execution-attempt-id", "", "Owned alignment execution attempt / 自有对齐任务的执行尝试")
	var verificationScope, expectedArgv alignmentStrings
	flags.Var(&verificationScope, "verification-scope", "Repeatable project-relative verification scope / 可重复的验证范围")
	flags.Var(&expectedArgv, "verification-arg", "Exact observed argv element, in order / 按顺序提供观察命令参数")
	var externalTexts, externalFiles alignmentStrings
	flags.Var(&externalTexts, "text", "Repeatable untrusted text / 可重复的不受信任文本")
	flags.Var(&externalFiles, "file", "Repeatable explicit untrusted file / 可重复的外部文本文件")
	externalStdin := flags.Bool("stdin", false, "Read untrusted stdin / 读取外部标准输入")
	externalSource := flags.String("source", "external", "Bounded public source label / 简短的公开来源标签")
	hookTimeout := flags.Duration("hook-timeout", 60*time.Second, "Custom guardrail hook timeout / 自定义护栏时限")
	gitPath := flags.String("git-path", "", "Selected worktree / 选择Git工作树")
	gitIndex := flags.String("git-index-file", "", "Explicit Git-owned effective index (commit only) / 显式选择Git受管有效索引，仅commit")
	gitOperation := flags.String("operation", "commit", "commit or push / 提交或推送")
	message := flags.String("commit-message", "", "Exact commit message / 提交说明")
	messageFile := flags.String("commit-message-file", "", "Selected message file / 提交说明文件")
	requireMessage := flags.Bool("require-message", false, "Require detailed message / 必须提供完整说明")
	strictEvidence := flags.Bool("strict-evidence", false, "Require observed staged evidence / 强制暂存观察证据")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora guard --action commit [--operation commit|push] [--path <project>] [--git-path <worktree>] [--git-index-file <Git-owned-index>] [--strict-evidence] [--commit-message <text>|--commit-message-file <file>] [--require-message] [--json]")
		fmt.Fprintln(stdout, "tenetora guard --action claim --verification-command <exact-text> --verification-status passed|failed|blocked|skipped --owner-id <owner> --session-id <host> [--verification-scope <path>] [--json]\ntenetora guard --action claim --check-proof-only [--claim-proof <Go-claim-id>] --owner-id <owner> --session-id <host> [--alignment-id <task>] [--json]\ntenetora guard --action claim --execution-receipt <path> --owner-id <owner> --session-id <host> [--verification-arg <exact-argv-element>] [--json]\ntenetora guard --action claim --claim-kind partial-verification --check-proof-only --owner-id <owner> --execution-receipt <path> [--json]\ntenetora guard --action rules [--path <project>] [--hook-timeout 60s] [--json]\ntenetora guard --action external-input [--text <data>] [--file <explicit-file>] [--stdin] [--source <public-label>] [--json]\ntenetora guard --action alignment --goal <goal> --risk-level low|medium|high [--alignment-id <task>] [--owner-id <owner>] [--session-id <host-session>] [--conversation-id <conversation>] [--tool <tool>] [--json]\nCompletion: --claim-kind completion --alignment-id <task> --conversation-id <conversation> --tool <known-tool>; full-project passed evidence only. Recovery: --resume-completion [--claim-proof <same-id>].\nAlignment checks and partial claims never certify completion; no claim authorizes Git operations or release.")
		fmt.Fprintln(stdout, "Claim metadata: [--provider <text>] [--model <text>] records declarations only; lookup filters use returned canonical values. / 声明元数据不授予身份权限；查询使用返回的规范值。")
		fmt.Fprintln(stdout, "Proof lookup: [--execution-attempt-id <owned-attempt>] filters claims; [--execution-receipt <expected-run>] requires the same authenticated run. Owner-only receipt lookup remains a latest-run diagnostic. / 凭证查询可限定自有尝试和同次执行；仅 owner 的收据查询仍为最新执行诊断。")
		return 0
	}
	touched := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { touched[f.Name] = true })
	if *action == "commit" {
		invalid := flags.NArg() != 0 || touched["commit-message"] && touched["commit-message-file"] || touched["git-index-file"] && (*gitIndex == "" || *gitOperation != "commit")
		for name := range touched {
			switch name {
			case "action", "path", "p", "json", "git-path", "git-index-file", "operation", "commit-message", "commit-message-file", "require-message", "strict-evidence":
			default:
				invalid = true
			}
		}
		if invalid {
			fmt.Fprintln(stderr, "Git guard flags are inconsistent. / Git守卫参数组合无效。")
			return 2
		}
		var text *string
		if touched["commit-message"] {
			text = message
		}
		return runGitGuard(ctx, *root, *messageFile, *gitIndex, lang, commitguard.Options{Operation: *gitOperation, GitPath: *gitPath, Message: text, RequireMessage: *requireMessage, Strict: *strictEvidence || os.Getenv("TENETORA_STRICT_EVIDENCE") == "1"}, *jsonOutput, stdout, stderr)
	}
	for _, name := range []string{"git-path", "git-index-file", "operation", "commit-message", "commit-message-file", "require-message", "strict-evidence"} {
		if touched[name] {
			fmt.Fprintln(stderr, "Git flags require action commit. / Git参数需要commit动作。")
			return 2
		}
	}
	if *action == "rules" {
		invalid := flags.NArg() != 0
		for name := range touched {
			switch name {
			case "action", "path", "p", "json", "hook-timeout":
			default:
				invalid = true
			}
		}
		if invalid {
			fmt.Fprintln(stderr, "Rules guard always runs the complete native suite. / 规则护栏始终运行完整原生检查。")
			return 2
		}
		return renderGuardrails(ctx, *root, guardrails.Options{HookTimeout: *hookTimeout}, lang, "go", *jsonOutput, true, stdout, stderr)
	}
	if touched["hook-timeout"] {
		fmt.Fprintln(stderr, "hook-timeout requires rules guard. / hook时限只适用于rules动作。")
		return 2
	}
	externalUsed := touched["text"] || touched["file"] || touched["stdin"] || touched["source"]
	if *action == "external-input" {
		invalid := flags.NArg() != 0
		for name := range touched {
			switch name {
			case "action", "path", "p", "json", "text", "file", "stdin", "source":
			default:
				invalid = true
			}
		}
		if invalid {
			fmt.Fprintln(stderr, "External input action flags are inconsistent. / 外部输入动作参数组合无效。")
			return 2
		}
		return runObservedExternalInput(ctx, *root, []string(externalTexts), []string(externalFiles), *externalStdin, *externalSource, lang, *jsonOutput, stdin, stdout, stderr)
	}
	if externalUsed {
		fmt.Fprintln(stderr, "External input flags require action external-input. / 外部输入参数需要 external-input 动作。")
		return 2
	}
	if *action != "claim" && (touched["provider"] || touched["model"]) {
		fmt.Fprintln(stderr, "Execution metadata flags require action claim. / 执行元数据参数需要 claim 动作。")
		return 2
	}
	alignmentFlagsUsed := false
	for _, name := range []string{"alignment-id", "session-id", "conversation-id", "conversation-continuity-id", "tool", "goal", "risk-level", "scope", "non-goal", "acceptance-criterion"} {
		alignmentFlagsUsed = alignmentFlagsUsed || touched[name]
	}
	newClaimFlagsUsed := false
	for _, name := range []string{"verification-command", "verification-status", "expected-verification-command", "claim-proof", "execution-attempt-id", "verification-scope", "verification-arg", "resume-completion", "provider", "model"} {
		newClaimFlagsUsed = newClaimFlagsUsed || touched[name]
	}
	if *action == "alignment" {
		if flags.NArg() != 0 || newClaimFlagsUsed || touched["claim-kind"] || touched["check-proof-only"] || touched["execution-receipt"] {
			fmt.Fprintln(stderr, "Alignment guard does not accept claim or execution-receipt flags. / 对齐检查不接受 claim 或执行收据参数。")
			return 2
		}
		actorOwner := *owner
		if !touched["owner-id"] {
			actorOwner = firstLoopEnv("TENETORA_OWNER_ID", "TENETORA_ALIGNMENT_OWNER_ID", "TENETORA_HOST_OWNER_ID")
		}
		store, err := safeio.Open(*root)
		if err != nil {
			return operationError(stdout, stderr, *jsonOutput, err)
		}
		defer store.Close()
		lookupContext, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		result, err := alignment.CheckGuard(lookupContext, store, alignment.GuardRequest{ID: *alignmentID, Goal: *goal, RiskLevel: *risk,
			Actor: alignment.Identity{OwnerID: actorOwner, HostSessionID: *hostSession, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}, Scope: []string(scope), NonGoals: []string(nonGoals), AcceptanceCriteria: []string(criteria)}, time.Now().UTC())
		if err != nil {
			activity := recordFinalizedGuard(ctx, *root, "alignment-guard", "alignment", "error", false)
			if *jsonOutput {
				json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": inputguard.RedactOutput(err.Error()), "activity": activity})
			} else {
				fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
			}
			return 1
		}
		activity := recordFinalizedGuard(ctx, *root, "alignment-guard", "alignment", result.Status, true)
		if *jsonOutput {
			fields := map[string]any{}
			raw, _ := json.Marshal(result)
			json.Unmarshal(raw, &fields)
			fields["activity"] = activity
			err = json.NewEncoder(stdout).Encode(fields)
		} else {
			_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Alignment check", "对齐检查"), result.Code)
			if err == nil && result.AlignmentProof != "" {
				_, err = fmt.Fprintln(stdout, result.AlignmentProof)
			}
		}
		if err != nil || result.Status != "pass" {
			return 1
		}
		return 0
	}
	// Preserve the original receipt-only diagnostic. Supplying claim identity
	// or claim selectors chooses proof lookup with an expected execution.
	legacyReceiptLookup := *checkOnly && *receipt != "" && !newClaimFlagsUsed && !alignmentFlagsUsed && *hostSession == "" && *kind == "partial-verification"
	if *action == "claim" && !legacyReceiptLookup {
		if flags.NArg() != 0 || touched["goal"] || touched["risk-level"] || touched["scope"] || touched["non-goal"] || touched["acceptance-criterion"] ||
			*checkOnly && (*resumeCompletion || touched["verification-command"] || touched["verification-status"]) ||
			!*checkOnly && (touched["claim-proof"] && !*resumeCompletion || touched["expected-verification-command"]) {
			fmt.Fprintln(stderr, "Claim action flags are inconsistent. / claim 动作参数组合无效。")
			return 2
		}
		actorOwner := *owner
		if !touched["owner-id"] {
			actorOwner = firstLoopEnv("TENETORA_OWNER_ID", "TENETORA_ALIGNMENT_OWNER_ID", "TENETORA_HOST_OWNER_ID")
		}
		actor := alignment.Identity{OwnerID: actorOwner, HostSessionID: *hostSession, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}
		lookupContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		var result claim.Result
		var err error
		if *checkOnly {
			result, err = claim.Check(lookupContext, *root, claim.CheckRequest{Actor: actor, ID: *claimProof, AlignmentID: *alignmentID, AttemptID: *attempt, ExpectedReceipt: *receipt, Kind: *kind, Command: *expectedCommand, ExpectedArgv: []string(expectedArgv), Scope: []string(verificationScope), Provider: *provider, Model: *model}, time.Now().UTC())
		} else {
			claimKind := *kind
			if !touched["claim-kind"] {
				claimKind = ""
			}
			result, err = claim.Publish(lookupContext, *root, claim.Request{Actor: actor, AlignmentID: *alignmentID, AttemptID: *attempt, Kind: claimKind, Status: *verificationStatus,
				Command: *verificationCommand, ExecutionReceipt: *receipt, Scope: []string(verificationScope), ExpectedArgv: []string(expectedArgv), Resume: *resumeCompletion, ID: *claimProof, Provider: *provider, Model: *model}, time.Now().UTC())
		}
		if err != nil {
			if *jsonOutput && result.ClaimID != "" {
				json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": err.Error(), "claim_id": result.ClaimID, "claim_kind": result.Kind, "artifact_committed": result.ArtifactCommitted, "record_committed": result.RecordCommitted, "commit_state": result.CommitState, "completion_committed": result.CompletionCommitted, "warnings": result.Warnings})
				return 1
			}
			return operationError(stdout, stderr, *jsonOutput, err)
		}
		if *jsonOutput {
			err = json.NewEncoder(stdout).Encode(result)
		} else {
			_, err = fmt.Fprintf(stdout, "%s: %s\n%s\n", localized(lang, "Verification claim", "验证声明"), result.Status, result.ClaimID)
		}
		if err != nil || result.Status != "pass" {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || alignmentFlagsUsed || *action != "claim" || *kind != "partial-verification" || !*checkOnly || *owner == "" || *receipt == "" {
		fmt.Fprintln(stderr, localized(lang, "This guard operation is not implemented in the development skeleton.", "该 guard 动作尚未在开发骨架中实现。"))
		return 2
	}
	lookupContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body, err := verification.Check(lookupContext, *root, *owner, *receipt)
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	if *jsonOutput {
		err = json.NewEncoder(stdout).Encode(map[string]any{"status": "pass", "claim_kind": "partial-verification", "execution_assurance": "observed",
			"execution_run_id": body.RunID, "command_sha256": body.CommandSHA256,
			"limitations": []string{"receipt-lookup-only; no new claim proof issued", "receipt-lookup-does-not-certify-completion"}})
	} else {
		_, err = fmt.Fprintln(stdout, localized(lang, "Observed receipt is valid; completion is not certified.", "观察收据有效；尚未认证任务完成。"))
	}
	if err != nil {
		return 1
	}
	return 0
}

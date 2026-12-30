package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runRepair(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora repair", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	check := flags.Bool("check", false, "Inspect without writing / 只读检查")
	apply := flags.Bool("apply", false, "Apply the selected project repair / 应用选定项目修复")
	rebuild := flags.Bool("rebuild-history-view", false, "Select derived history repair / 选择派生历史修复")
	fix := flags.String("fix", "all", "all|claude-entrypoint|claude-local-entrypoint|skeleton-first-planning|alignment-lifecycle|subagent-governance|codex-legacy-registration")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	flags.BoolVar(output, "j", false, "JSON output / JSON 输出")
	session := flags.String("session-id", firstLoopEnv("TENETORA_SESSION_ID", "TENETORA_HOST_SESSION_ID"), "Native host session / 原生宿主会话")
	owner := flags.String("owner-id", firstLoopEnv("TENETORA_OWNER_ID", "TENETORA_ALIGNMENT_OWNER_ID", "TENETORA_HOST_OWNER_ID"), "Native owner / 原生owner")
	conversation := flags.String("conversation-id", firstLoopEnv("TENETORA_CONVERSATION_ID", "TENETORA_HOST_CONVERSATION_ID"), "Native conversation / 原生对话")
	continuity := flags.String("conversation-continuity-id", firstLoopEnv("TENETORA_CONVERSATION_CONTINUITY_ID", "TENETORA_HOST_CONVERSATION_CONTINUITY_ID"), "Native continuity / 原生连续性")
	tool := flags.String("tool", firstLoopEnv("TENETORA_TOOL", "TENETORA_HOOK_PLATFORM"), "Native tool / 原生工具")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora repair [--check|--apply] [--fix <code>|all] [-p <project>] [--json]\ntenetora repair --rebuild-history-view [--apply] [-p <project>] [--json]\nMachine Codex registration is inspected only with its explicit fix. / 仅显式选择 Codex 注册修复时检查机器配置。"); err != nil {
			return 1
		}
		return 0
	}
	touched := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { touched[f.Name] = true })
	if flags.NArg() != 0 || touched["check"] && touched["apply"] {
		fmt.Fprintln(stderr, "Select either --check or --apply. / 请选择 --check 或 --apply。")
		return 2
	}
	_ = check
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, fmt.Errorf("%s", inputguard.RedactOutput(err.Error())))
	}
	if *rebuild {
		for name := range touched {
			switch name {
			case "rebuild-history-view", "check", "apply", "path", "p", "json", "j":
			default:
				fmt.Fprintln(stderr, "History-view repair does not accept project or machine repair flags.")
				return 2
			}
		}
		forwarded := []string{"--rebuild-history-view", "--path", selected}
		if *apply {
			forwarded = append(forwarded, "--apply")
		}
		if *output {
			forwarded = append(forwarded, "--json")
		}
		return runHistoryRepair(ctx, forwarded, lang, stdout, stderr)
	}
	action := "check"
	if *apply {
		action = "apply"
	}
	if *fix == "codex-legacy-registration" {
		return runCodexRegistrationRepair(ctx, selected, action, lang, *output, stdout, stderr)
	}
	options := governance.ProjectRepairOptions{Fix: *fix, Actor: control.Identity{SessionID: *session, OwnerID: *owner, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}}
	var value governance.ProjectRepairResult
	if *apply {
		value, err = governance.ApplyProjectRepairs(ctx, selected, options, time.Now().UTC())
	} else {
		value, err = governance.CheckProjectRepairs(ctx, selected, options, time.Now().UTC())
	}
	code := 0
	if err != nil || value.Status == "blocked" || value.Status == "recovery-required" {
		code = 2
	}
	if *output {
		raw, _ := json.Marshal(value)
		var fields map[string]any
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		fields["codex_registration"] = map[string]any{"status": "not-requested", "reason": "Select the explicit machine fix to inspect Codex registration."}
		fields["authorization_eligible"] = false
		if err != nil {
			fields["error"] = inputguard.RedactOutput(err.Error())
		}
		changed := false
		if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
			return 1
		}
	} else {
		if _, printErr := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Tenetora repair", "Tenetora 修复"), value.Status); printErr != nil {
			return 1
		}
		for _, item := range value.Repairs {
			if _, err := fmt.Fprintf(stdout, "- %s: %s\n", item.Code, inputguard.RedactOutput(item.Reason)); err != nil {
				return 1
			}
		}
		for _, action := range value.Actions {
			if _, err := fmt.Fprintln(stdout, inputguard.RedactOutput(action)); err != nil {
				return 1
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
	}
	return code
}

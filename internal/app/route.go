package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/taskroute"
)

func routeReason(reason, lang string) string {
	if lang != "zh" {
		return reason
	}
	for _, pair := range [][2]string{{"explicit alignment request:", "显式决策对齐请求："}, {"approved or complete plan signal:", "已批准或完整计划信号："}, {"factual request; investigate directly", "事实查询：直接调查即可"}, {"narrow mechanical change", "范围明确的机械性变更"}, {"high-risk engineering surface:", "高风险工程范围："}, {"material decision ambiguity:", "存在实质决策歧义："}, {"multiple ambiguity signals:", "存在多个歧义信号："}, {"no material alignment signal detected", "未检测到需要决策对齐的实质信号"}} {
		if strings.HasPrefix(reason, pair[0]) {
			return pair[1] + strings.TrimPrefix(reason, pair[0])
		}
	}
	return reason
}
func runRoute(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora route", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	message := flags.String("message", "", "User request or summary / 用户请求或摘要")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	noRecord := flags.Bool("no-record", false, "No advice history / 不记录路由历史")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora route --message <request> [-p <project>] [--no-record] [--json]")
		return 0
	}
	provided := false
	flags.Visit(func(f *flag.Flag) { provided = provided || f.Name == "message" })
	if !provided || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "A route message is required.")
		return 2
	}
	value, err := taskroute.Load(ctx, *root, *message, !*noRecord)
	if err != nil {
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"format": taskroute.Format, "version": 1, "status": "error", "message": inputguard.RedactOutput(err.Error())})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 2
	}
	if *jsonOutput {
		raw, err := json.Marshal(value)
		if err != nil {
			return 1
		}
		var fields any
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		changed := false
		fields = redactPlanData(fields, &changed)
		if changed {
			fields.(map[string]any)["display_redacted"] = true
		}
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
		return 0
	}
	var writeErr error
	write := func(format string, args ...any) {
		if writeErr == nil {
			_, writeErr = fmt.Fprintf(stdout, format, args...)
		}
	}
	write("%s\n\n", localized(lang, "# Tenetora Route", "# Tenetora 路由"))
	write("%s%s\n", localized(lang, "Recommended contexts: ", "建议上下文："), strings.Join(value.Contexts, ", "))
	write("%s%s\n", localized(lang, "Fallback contexts: ", "回退上下文："), strings.Join(value.Fallback, ", "))
	if lang == "zh" {
		write("决策对齐：%s（风险等级 %s，heuristic）\n", value.Alignment.Recommendation, value.Alignment.RiskLevel)
	} else {
		write("Decision alignment: %s (%s risk, heuristic)\n", value.Alignment.Recommendation, value.Alignment.RiskLevel)
	}
	for _, reason := range value.Alignment.Reasons {
		write("- %s\n", routeReason(reason, lang))
	}
	if lang == "zh" {
		write("规划技能：%s（%s）\n", value.Planning.Recommendation, value.Planning.Trigger)
	} else {
		write("Planning skill: %s (%s)\n", value.Planning.Recommendation, value.Planning.Trigger)
	}
	for _, reason := range value.Planning.Reasons {
		write("- %s\n", reason)
	}
	if lang == "zh" {
		write("选择交互：%s（%s）\n", value.Choice.Recommendation, value.Choice.Transport)
	} else {
		write("Choice interaction: %s (%s)\n", value.Choice.Recommendation, value.Choice.Transport)
	}
	if len(value.Choice.Signals) > 0 {
		write("- %s%s\n", localized(lang, "Signals: ", "检测到："), strings.Join(value.Choice.Signals, ", "))
	}
	if value.Choice.Recommendation == "ask-directly" {
		write("- %s\n", localized(lang, "Direct format: recommended + alternative + custom; no queued follow-up", "直接问题格式：推荐方案 + 替代方案 + 自定义方案；不使用排队追问"))
	}
	if lang == "zh" {
		write("子代理调度：%s（heuristic；CLI 不会启动 agent）\n", value.Delegation.Recommendation)
	} else {
		write("Subagent delegation: %s (heuristic; CLI does not spawn agents)\n", value.Delegation.Recommendation)
	}
	for _, role := range value.Delegation.Roles {
		write("- %s: %s\n", role.Role, routeReason(role.Reason, lang))
		write("  %s%s\n", localized(lang, "record with: ", "记录命令："), role.RecordingCommand)
		write("  %s%s\n", localized(lang, "built-in fallback prompt: ", "内置回退提示词："), role.RenderPromptCommand)
	}
	write("\n%s\n", localized(lang, "Commands:", "命令："))
	for _, command := range value.Commands {
		write("- %s\n", command)
	}
	write("\n%s\n", localized(lang, "This is a heuristic route. If the task is broader than detected, also load the fallback context.", "这是 heuristic 路由；如果实际任务范围更广，请同时加载回退上下文。"))
	if writeErr != nil {
		return 1
	}
	return 0
}

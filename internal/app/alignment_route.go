package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func runAlignmentRoute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora alignment-route", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	create := flags.Bool("create", false, "Create current-prompt context request / 创建当前轮次上下文请求")
	selectTarget := flags.Bool("select", false, "Select one candidate / 选择单个候选")
	status := flags.Bool("status", false, "Inspect current request / 查看当前请求")
	resolve := flags.Bool("resolve", false, "Validate selected context for exact prompt / 验证当前提示词的上下文选择")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	flags.Bool("json", false, "JSON output / JSON 输出")
	request := flags.String("request-id", "", "Current routing request ID / 当前路由请求 ID")
	task := flags.String("session-id", "", "Task ID / 任务 ID")
	message := flags.String("message", "", "Current user prompt; only its digest is stored / 当前提示词，仅保存摘要")
	ownerDefault := os.Getenv("TENETORA_ALIGNMENT_OWNER_ID")
	if ownerDefault == "" {
		ownerDefault = os.Getenv("TENETORA_OWNER_ID")
	}
	if ownerDefault == "" {
		ownerDefault = os.Getenv("TENETORA_CONVERSATION_ID")
	}
	owner := flags.String("owner-id", ownerDefault, "Owner identity / owner 身份")
	conversation := flags.String("conversation-id", os.Getenv("TENETORA_CONVERSATION_ID"), "Conversation / 宿主对话")
	continuity := flags.String("conversation-continuity-id", os.Getenv("TENETORA_CONVERSATION_CONTINUITY_ID"), "Continuity / 宿主连续性")
	toolDefault := os.Getenv("TENETORA_TOOL")
	if toolDefault == "" {
		toolDefault = "unknown"
	}
	tool := flags.String("tool", toolDefault, "Host tool / 宿主工具")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora alignment-route --create --message <prompt> | --select --request-id <request> --session-id <task> | --status --request-id <request> | --resolve --request-id <request> --message <prompt>\nRequires matching owner, conversation/continuity and tool. Context selection never grants user approval or execution permission. / 上下文选择永远不构成用户批准或执行授权。"); err != nil {
			return 1
		}
		return 0
	}
	count := 0
	for _, value := range []bool{*create, *selectTarget, *status, *resolve} {
		if value {
			count++
		}
	}
	if count != 1 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Select exactly one routing action. / 请选择一个路由动作。")
		return 2
	}
	store, err := safeio.Open(*root)
	if err != nil {
		fmt.Fprintln(stderr, "Project root is unavailable. / 项目根不可用。")
		return 1
	}
	defer store.Close()
	identity := alignment.Identity{OwnerID: *owner, ConversationID: *conversation, ContinuityID: *continuity, Tool: *tool}
	now := time.Now().UTC()
	output := map[string]any{"authorization_eligible": false, "boundary": "context-selection-only; not user approval, alignment confirmation or execution authorization"}
	if *create || *selectTarget {
		_, err = alignment.Sweep(ctx, store, now, true)
	}
	committed := false
	if err == nil {
		if *create {
			var value alignment.RouteRequest
			value, err = alignment.CreateRoute(ctx, store, *message, identity, now)
			if err == nil || value.ID != "" {
				output["status"] = "created"
				output["request"] = value
				committed = err != nil && value.ID != ""
			}
		} else if *status {
			var value alignment.RouteRequest
			value, err = alignment.RouteStatus(ctx, store, *request, identity, now)
			if err == nil {
				output["status"] = "current"
				output["request"] = value
			}
		} else {
			var value alignment.RouteSelection
			if *selectTarget {
				value, err = alignment.SelectRoute(ctx, store, *request, *task, identity, now)
			} else {
				value, err = alignment.ResolveRoute(ctx, store, *request, *message, identity, now)
			}
			if err == nil || *selectTarget && value.Request.ID != "" {
				output["status"] = "selected"
				output["selection"] = value
				committed = err != nil && *selectTarget && value.Request.ID != ""
			}
		}
	}
	code := 0
	if err != nil {
		code = 1
		alignmentPublicationFailure(output, err, committed)
		output["message"] = err.Error()
	}
	if json.NewEncoder(stdout).Encode(output) != nil {
		return 1
	}
	return code
}

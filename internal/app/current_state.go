package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/currentstate"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runCurrentState(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora state", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	pretty := flags.Bool("json", false, "Formatted JSON output / 格式化 JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	action := ""
	remaining := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "status", "check", "rebuild":
			if action != "" {
				return 2
			}
			action = args[index]
		case "--path", "-p", "-path", "--p":
			remaining = append(remaining, args[index])
			if index+1 < len(args) {
				index++
				remaining = append(remaining, args[index])
			}
		default:
			remaining = append(remaining, args[index])
		}
	}
	if flags.Parse(remaining) != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora state status|check|rebuild [--path <project>] [--json]"); err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 || action == "" {
		fmt.Fprintln(stderr, localized(lang, "Select state status, check or rebuild.", "请选择 state status、check 或 rebuild。"))
		return 2
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *pretty, fmt.Errorf("%s", inputguard.RedactOutput(err.Error())))
	}
	store, err := governance.OpenProjectRoot(selected)
	if err != nil {
		return operationError(stdout, stderr, *pretty, fmt.Errorf("%s", inputguard.RedactOutput(err.Error())))
	}
	defer store.Close()

	actor := currentStateActor()
	now := time.Now().UTC()
	var view currentstate.View
	var check currentstate.Check
	if action == "rebuild" {
		view, check, err = currentstate.Rebuild(ctx, store, actor, now)
	} else {
		view, check = currentstate.Observe(ctx, store, actor, now)
	}
	if err != nil {
		return operationError(stdout, stderr, true, fmt.Errorf("%s", inputguard.RedactOutput(err.Error())))
	}
	encoder := json.NewEncoder(stdout)
	if *pretty {
		encoder.SetIndent("", "  ")
	}
	if action == "check" || action == "rebuild" && check.Status != "pass" {
		if err := encoder.Encode(check); err != nil || check.Status != "pass" {
			return 1
		}
		return 0
	}
	if err := encoder.Encode(struct {
		currentstate.View
		Consistency currentstate.Check `json:"consistency"`
	}{View: view, Consistency: check}); err != nil {
		return 1
	}
	return 0
}

func currentStateActor() control.Identity {
	actor := control.Identity{
		SessionID:      firstLoopEnv("TENETORA_SESSION_ID", "TENETORA_HOST_SESSION_ID"),
		OwnerID:        firstLoopEnv("TENETORA_OWNER_ID", "TENETORA_ALIGNMENT_OWNER_ID", "TENETORA_HOST_OWNER_ID"),
		ConversationID: firstLoopEnv("TENETORA_CONVERSATION_ID", "TENETORA_HOST_CONVERSATION_ID"),
		ContinuityID:   firstLoopEnv("TENETORA_CONVERSATION_CONTINUITY_ID", "TENETORA_HOST_CONVERSATION_CONTINUITY_ID"),
		Tool:           firstLoopEnv("TENETORA_TOOL", "TENETORA_HOOK_PLATFORM"),
	}
	if actor.Tool == "" {
		actor.Tool = "unknown"
	}
	return actor
}

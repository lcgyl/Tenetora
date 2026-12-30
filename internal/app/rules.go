package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/rules"
)

func runRules(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora rules", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	contextValue := flags.String("context", "", "Comma-separated task contexts / 逗号分隔任务上下文")
	noRecord := flags.Bool("no-record", false, "Read without consumption event / 只读且不记录消费")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora rules --context <context[,context]> [-p <project>] [--no-record] [--json]")
		return 0
	}
	names, err := rules.Normalize(*contextValue)
	if flags.NArg() != 0 && err == nil {
		err = fmt.Errorf("unexpected rules argument")
	}
	var value rules.Payload
	if err == nil {
		value, err = rules.Load(ctx, *root, names, !*noRecord)
	}
	if err != nil {
		message := inputguard.RedactOutput(err.Error())
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"format": rules.Format, "version": 1, "status": "error", "message": message, "available_contexts": rules.Available()})
		} else {
			fmt.Fprintln(stderr, message)
			fmt.Fprintln(stderr, "Available contexts: "+strings.Join(rules.Available(), ", "))
		}
		return 2
	}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(value) != nil {
			return 1
		}
		return 0
	}
	if _, err = fmt.Fprintf(stdout, "%s%s\n\n", localized(lang, "# Tenetora Rules: ", "# Tenetora 规则："), value.Context); err != nil {
		return 1
	}
	for _, item := range value.Files {
		marker := localized(lang, "missing", "缺失")
		if item.Exists {
			marker = localized(lang, "found", "已找到")
		}
		if _, err = fmt.Fprintf(stdout, "## %s (%s)\n\n", item.Path, marker); err != nil {
			return 1
		}
		content := localized(lang, "No project file found for this rule slot.", "此规则位置没有对应的项目文件。")
		if item.Content != nil {
			content = strings.TrimRight(*item.Content, " \t\r\n")
		}
		if _, err = fmt.Fprintln(stdout, content+"\n"); err != nil {
			return 1
		}
	}
	if len(value.Missing) > 0 {
		if _, err = fmt.Fprintln(stdout, localized(lang, "Missing rule slots:", "缺失的规则位置：")); err != nil {
			return 1
		}
		for _, path := range value.Missing {
			if _, err = fmt.Fprintln(stdout, "- "+path); err != nil {
				return 1
			}
		}
	}
	return 0
}

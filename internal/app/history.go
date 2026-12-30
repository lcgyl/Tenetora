package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// This explicit repair slice only rebuilds a derived view, never raw authority.
// Other project/machine repair capabilities remain unsupported until T30/T53a.
func runHistoryRepair(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora repair", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	rebuild := flags.Bool("rebuild-history-view", false, "Select Go derived history view repair / 选择 Go 历史派生视图修复")
	apply := flags.Bool("apply", false, "Apply the explicitly selected repair / 执行选定修复")
	jsonOutput := flags.Bool("json", false, "Machine-readable output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora repair --rebuild-history-view [--apply] [--path <project>] [--json]")
		return 0
	}
	if flags.NArg() != 0 || !*rebuild {
		fmt.Fprintln(stderr, localized(lang, "Only the explicit --rebuild-history-view repair is implemented.", "目前仅实现显式 --rebuild-history-view 修复。"))
		return 2
	}
	store, err := safeio.Open(*root)
	if err != nil {
		fmt.Fprintln(stderr, "Project root is unavailable. / 项目根不可用。")
		return 1
	}
	defer store.Close()
	var value history.Snapshot
	if *apply {
		value, err = history.RebuildView(ctx, store)
	} else {
		value, err = history.Read(ctx, store)
	}
	status := "checked"
	if *apply && err == nil {
		status = "rebuilt"
	}
	message := ""
	code := 0
	if err != nil {
		status = "error"
		message = err.Error()
		code = 1
	}
	output := struct {
		Status     string           `json:"status"`
		History    history.Snapshot `json:"history"`
		Message    string           `json:"message"`
		Capability string           `json:"capability"`
	}{status, value, message, "go-history-derived-view-only"}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(output) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintln(stdout, status); err != nil {
			return 1
		}
		if message != "" {
			fmt.Fprintln(stderr, message)
		}
	}
	return code
}

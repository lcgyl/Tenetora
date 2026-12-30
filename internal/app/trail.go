package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func runTrail(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	const usage = "tenetora trail (status | rebuild | compact) [--path <project>] [--keep-events <count>] [--json]"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, err := fmt.Fprintln(stdout, usage)
		if err != nil {
			return 1
		}
		return 0
	}
	flags := flag.NewFlagSet("tenetora trail", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	keep := flags.Int("keep-events", history.CurrentEvents, "Active event retention after compaction / 压缩后保留的活动事件")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	remaining := flags.Args()
	if len(remaining) == 0 || (remaining[0] != "status" && remaining[0] != "rebuild" && remaining[0] != "compact") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	action := remaining[0]
	if err := flags.Parse(remaining[1:]); err != nil || flags.NArg() != 0 || *keep < 1 {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Cannot select the project history root.", "无法定位项目历史根目录。"))
		return 1
	}
	store, err := safeio.OpenInput(selected)
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Cannot select the project history root.", "无法定位项目历史根目录。"))
		return 1
	}
	defer store.Close()
	value := history.Snapshot{}
	payload := map[string]any{
		"version": 1, "status": "ready", "source": "native-journal", "authorization_eligible": false,
		"journal":   filepath.ToSlash(history.Directory + "/active.jsonl"),
		"view":      filepath.ToSlash(history.Directory + "/current.jsonl"),
		"retention": map[string]any{"active_event_threshold": history.CompactAt, "compatibility_view_max_events": history.CurrentEvents},
	}
	switch action {
	case "status":
		value, err = history.Read(ctx, store)
	case "rebuild":
		value, err = history.RebuildView(ctx, store)
		payload["rebuilt"] = err == nil
	case "compact":
		var changed *history.Compaction
		changed, value, err = history.CompactAndRead(ctx, store, *keep)
		if changed != nil {
			payload["compacted"] = *changed
		}
	}
	_, old := store.EntryMode(ctx, ".tenetora/state/governance-trail.json")
	payload["legacy_history_present"] = !errors.Is(old, fs.ErrNotExist) && old == nil
	payload["events"], payload["retained_events"], payload["archives"] = len(value.Events), value.Retained, value.Archives
	payload["invalid_events"], payload["conflicting_events"] = 0, 0
	if value.Status == "missing" {
		payload["status"] = "missing"
	}
	if err != nil {
		payload["status"], payload["error"] = "blocked", err.Error()
	}
	var writeErr error
	if *output {
		writeErr = json.NewEncoder(stdout).Encode(payload)
	} else {
		_, writeErr = fmt.Fprintf(stdout, "trail %s events=%d retained=%d\n", payload["status"], len(value.Events), value.Retained)
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
	}
	if err != nil || writeErr != nil {
		return 1
	}
	return 0
}

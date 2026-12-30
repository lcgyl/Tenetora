package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/rulecapture"
)

func runCaptureRule(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora capture-rule", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	text := flags.String("text", "", "Proposed or confirmed rule / 提议或已确认的规则")
	destination := flags.String("destination", "", "Explicit governance target / 显式治理目标")
	source := flags.String("source", "chat", "Single-line source label / 单行来源标签")
	apply := flags.Bool("apply", false, "Explicitly append the rule / 显式追加规则")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	flags.BoolVar(jsonOutput, "j", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora capture-rule --text <rule> [-p <project>] [--destination <governance-file>] [--source <label>] [--apply] [--json]")
		return 0
	}
	if flags.NArg() != 0 || rulecapture.CleanText(*text) == "" {
		fmt.Fprintln(stderr, "A nonempty rule text is required.")
		return 2
	}
	var target *string
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "destination" {
			target = destination
		}
	})
	value, err := rulecapture.Capture(ctx, *root, rulecapture.Request{Text: *text, Source: *source, Destination: target, Apply: *apply}, time.Now())
	if err != nil {
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"format": rulecapture.Format, "status": "fail", "code": "capture-rule-rejected", "message": inputguard.RedactOutput(err.Error()), "authorization_eligible": false, "operation_committed": value.OperationCommitted, "publication": value.Publication})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
			if value.Publication != nil {
				fmt.Fprintf(stderr, "Rule committed=%t; recovery-required=%t\n", value.OperationCommitted, value.Publication.RecoveryRequired)
			}
		}
		return 1
	}
	if *jsonOutput {
		if json.NewEncoder(stdout).Encode(value) != nil {
			return 1
		}
		return 0
	}
	if _, err := fmt.Fprintf(stdout, "# Rule Capture\n\nStatus: `%s`\n", value.Status); err != nil {
		return 1
	}
	if value.MatchedPath != "" {
		if _, err := fmt.Fprintf(stdout, "Matched: `%s`\n", value.MatchedPath); err != nil {
			return 1
		}
	}
	if value.Target != "" {
		if _, err := fmt.Fprintf(stdout, "Target: `%s`\n", value.Target); err != nil {
			return 1
		}
	}
	if _, err := fmt.Fprintln(stdout, "Rule: "+value.Rule); err != nil {
		return 1
	}
	return 0
}

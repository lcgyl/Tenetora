package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/lcgyl/tenetora/internal/crossimpact"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runCrossImpact(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora cross-impact", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Governed project / 受管项目")
	flags.StringVar(root, "p", ".", "Governed project / 受管项目")
	check := flags.Bool("check", false, "Validate explicit relationship evidence / 校验显式关系资料")
	analyze := flags.Bool("analyze", false, "Analyze direct declared consumers / 分析显式直接消费者")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	var producers, changed alignmentStrings
	flags.Var(&producers, "producer", "Repeatable producer module / 可重复生产者模块")
	flags.Var(&changed, "changed-file", "Repeatable project-relative changed file / 可重复变更路径")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora cross-impact (--check | --analyze --producer <module> --changed-file <relative-path>) [-p <project>] [--json]")
		return 0
	}
	if *check == *analyze || flags.NArg() != 0 || *check && (len(producers) > 0 || len(changed) > 0) {
		fmt.Fprintln(stderr, localized(lang, "Inconsistent cross-impact arguments.", "跨模块影响分析参数组合无效。"))
		return 2
	}
	var result crossimpact.Result
	var err error
	if *check {
		result, err = crossimpact.Check(ctx, *root)
	} else {
		result, err = crossimpact.Analyze(ctx, *root, []string(producers), []string(changed))
	}
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, fmt.Errorf("cross-impact inputs unavailable: %s", inputguard.RedactOutput(err.Error())))
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return 1
	}
	var fields any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return 1
	}
	redacted := false
	fields = redactPlanData(fields, &redacted)
	object := fields.(map[string]any)
	if redacted {
		object["display_redacted"] = true
		for _, item := range object["verification_matrix"].([]any) {
			item.(map[string]any)["commands"] = []any{}
		}
		for _, item := range object["relationships"].([]any) {
			item.(map[string]any)["verification_commands"] = []any{}
		}
	}
	if *jsonOutput {
		err = json.NewEncoder(stdout).Encode(fields)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Cross-module impact", "跨模块影响"), result.Status)
		if err == nil {
			safe, encodeErr := json.Marshal(fields)
			if encodeErr != nil {
				return 1
			}
			_, err = fmt.Fprintln(stdout, string(safe))
		}
	}
	if err != nil {
		return 1
	}
	switch result.Status {
	case "pass":
		return 0
	case "unknown":
		return 2
	default:
		return 1
	}
}

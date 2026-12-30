package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/readiness"
)

func runReleaseReadiness(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora release-readiness", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	required := flags.Bool("require-independent-review", false, "Require full current HEAD review / 要求当前HEAD完整审查")
	record := flags.String("release-record", "", "Observed release preflight record / 实际发布预检记录")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora release-readiness [-p <project>] [--require-independent-review] [--release-record <file>] [--json]")
		return 0
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected release-readiness argument.")
		return 2
	}
	value, err := readiness.Build(ctx, readiness.Request{
		Root: *root, ReleaseRecord: *record, RequireIndependentReview: *required, Actor: currentStateActor(),
	}, time.Now().UTC())
	if err != nil {
		if *jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]string{"status": "error", "error": inputguard.RedactOutput(err.Error())})
		} else {
			fmt.Fprintln(stderr, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	if *jsonOutput {
		raw, e := json.Marshal(value)
		if e != nil {
			return 1
		}
		var fields any
		if e = json.Unmarshal(raw, &fields); e != nil {
			return 1
		}
		changed := false
		fields = redactPlanData(fields, &changed)
		if changed {
			fields.(map[string]any)["display_redacted"] = true
		}
		err = json.NewEncoder(stdout).Encode(fields)
	} else {
		_, err = fmt.Fprintf(stdout, "%s: %s (%s)\n", localized(lang, "Release readiness", "发布就绪检查"), value.Status, value.Scope)
		if err == nil {
			for _, check := range value.Checks {
				if _, err = fmt.Fprintf(stdout, "- %s: %s — %s\n", check.Name, check.Status, inputguard.RedactOutput(check.Message)); err != nil {
					break
				}
			}
		}
	}
	if err != nil || value.Status == "blocked" {
		return 1
	}
	return 0
}

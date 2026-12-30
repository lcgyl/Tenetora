package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/configaudit"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

func runAuditConfigs(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora audit-configs", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	flags.BoolVar(output, "j", false, "JSON output / JSON 输出")
	reconcile := flags.Bool("reconcile", false, "Propose entrypoint candidates / 生成入口候选")
	write := flags.Bool("write", false, "Publish candidate artifacts only / 仅写入候选产物")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected audit-configs arguments. / audit-configs 参数多余。")
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora audit-configs [-p <project>] [--json] [--reconcile [--write]]\nReconcile publishes proposals; existing entrypoints are preserved. / 收敛仅生成候选，保留既有入口。"); err != nil {
			return 1
		}
		return 0
	}
	if *write && !*reconcile {
		fmt.Fprintln(stderr, "--write requires --reconcile")
		return 2
	}
	fail := func(err error) int {
		message := inputguard.RedactOutput(err.Error())
		if *output {
			json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": message})
		} else {
			fmt.Fprintln(stderr, message)
		}
		return 2
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		return fail(err)
	}
	report, err := configaudit.Audit(ctx, selected, configaudit.Options{UserHome: userHome, SearchPath: os.Getenv("PATH"), ZCodeHome: os.Getenv("ZCODE_HOME"), Reconcile: *reconcile})
	if err != nil {
		return fail(err)
	}
	var publication *governance.ConfigReconcileResult
	var writeErr error
	if *write {
		value, publishErr := governance.PublishConfigReconcile(ctx, selected, *report.ReconcilePlan, time.Now().UTC())
		publication = &value
		writeErr = publishErr
		report.ReconcileActions = []string{}
		for _, path := range value.Paths {
			report.ReconcileActions = append(report.ReconcileActions, "write "+path)
		}
	}
	if *output {
		raw, err := json.Marshal(report)
		if err != nil {
			return fail(err)
		}
		var value map[string]any
		if json.Unmarshal(raw, &value) != nil {
			return 2
		}
		if publication != nil {
			value["publication"] = publication
		}
		if writeErr != nil {
			value["error"] = inputguard.RedactOutput(writeErr.Error())
		}
		changed := false
		if json.NewEncoder(stdout).Encode(redactPlanData(value, &changed)) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprint(stdout, configaudit.Markdown(report, lang)); err != nil {
			return 1
		}
		if publication != nil {
			if _, err := fmt.Fprintf(stdout, "\n%s: %s\n", localized(lang, "Candidate publication", "候选发布"), publication.Status); err != nil {
				return 1
			}
		}
		if writeErr != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(writeErr.Error()))
		}
	}
	if writeErr != nil {
		return 2
	}
	return 0
}

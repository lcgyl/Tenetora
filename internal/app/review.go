package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/projectreview"
)

func runReview(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora review", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	apply := flags.Bool("apply", false, "Refresh before review / 审查前刷新")
	confirm := flags.Bool("confirm-defaults-reviewed", false, "Explicit semantic defaults attestation / 明确声明已语义审阅默认规则")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	var options governance.InitOptions
	flags.StringVar(&options.RepositoryScope, "repository-scope", "ask", "ask|parent|all|<paths>")
	flags.StringVar(&options.UpdateStrategy, "strategy", "merge", "diff|backup|merge|replace")
	flags.StringVar(&options.Tools, "tools", "auto", "Tools / 工具")
	flags.StringVar(&options.Tools, "t", "auto", "Tools / 工具")
	flags.StringVar(&options.Mode, "mode", "auto", "auto|scaffold|extract")
	flags.StringVar(&options.Mode, "m", "auto", "auto|scaffold|extract")
	flags.StringVar(&options.Migrate, "migrate", "ask", "ask|plan|ignore|transfer|merge")
	flags.StringVar(&options.Entrypoints, "entrypoints", "plan", "plan|backup|merge")
	flags.StringVar(&options.Gitignore, "gitignore", "auto", "auto|yes|no")
	flags.StringVar(&options.Defaults, "defaults", "missing", "off|missing|suggest")
	include := flags.Bool("include-global-migration-scan", false, "Explicit global scan / 显式全局扫描")
	skip := flags.Bool("skip-global-migration-scan", false, "Project sources only / 仅项目来源")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora review [-p <project>] [--apply --strategy merge|diff|backup|replace] [--confirm-defaults-reviewed] [--json]\nDefaults confirmation is a semantic attestation, not goal completion. / 默认规则确认是语义审查声明，不是目标完成凭证。"); err != nil {
			return 1
		}
		return 0
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected review argument. / review 参数多余。")
		return 2
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "tools" || f.Name == "t" {
			options.ToolsSpecified = true
		}
	})
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, fmt.Errorf("%s", inputguard.RedactOutput(err.Error())))
	}
	var refreshed *governance.InitResult
	if *apply {
		options.IncludeGlobal = *include && !*skip
		options.SkipGlobal = !options.IncludeGlobal
		options.UserHome, err = os.UserHomeDir()
		if err != nil {
			return operationError(stdout, stderr, *output, err)
		}
		options.ManagedHome, err = governanceHome()
		if err != nil {
			return operationError(stdout, stderr, *output, err)
		}
		options.ManagedHome, err = expandSelectedDirectory(options.ManagedHome)
		if err != nil {
			return operationError(stdout, stderr, *output, err)
		}
		value, refreshErr := governance.Refresh(ctx, selected, options, time.Now().UTC())
		refreshed = &value
		if refreshErr != nil {
			if *output {
				raw, _ := json.Marshal(map[string]any{"status": "refresh-failed", "reviewed": false, "refresh": value, "error": inputguard.RedactOutput(refreshErr.Error())})
				var fields any
				json.Unmarshal(raw, &fields)
				changed := false
				if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
					return 1
				}
			} else {
				for _, project := range value.Projects {
					if printInitProjectOutcome(stdout, stderr, project, lang) != nil {
						return 1
					}
				}
				fmt.Fprintln(stderr, inputguard.RedactOutput(refreshErr.Error()))
			}
			return 1
		}
	}
	value, reviewErr := projectreview.Review(ctx, selected, projectreview.Options{Now: time.Now().UTC(), ConfirmDefaultsReviewed: *confirm})
	if *output {
		raw, _ := json.Marshal(value)
		var fields map[string]any
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		if refreshed != nil {
			fields["refresh"] = refreshed
			fields["review_read_only"] = value.ReadOnly
			fields["read_only"] = false
		}
		if reviewErr != nil {
			fields["error"] = inputguard.RedactOutput(reviewErr.Error())
		}
		changed := false
		if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
			return 1
		}
	} else {
		if refreshed != nil {
			for _, project := range refreshed.Projects {
				if printInitProjectOutcome(stdout, stderr, project, lang) != nil {
					return 1
				}
			}
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n%s: %s\n%s: %s\n", localized(lang, "Harness review", "治理目录审查"), value.Status, localized(lang, "Validation", "验证"), value.Validation.Status, localized(lang, "Audit", "审计"), value.Audit.Status); err != nil {
			return 1
		}
		if value.Changes.IndexText != "" {
			if _, err := fmt.Fprintln(stdout, inputguard.RedactOutput(value.Changes.IndexText)); err != nil {
				return 1
			}
		}
		if _, err := fmt.Fprintf(stdout, "%s: %s\n%s: %s\n", localized(lang, "Latest update report", "最新更新报告"), value.Changes.LatestReport, localized(lang, "Latest update diff", "最新更新差异"), value.Changes.LatestDiff); err != nil {
			return 1
		}
		if *confirm {
			if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Defaults review", "默认规则审查"), value.DefaultsStatus); err != nil {
				return 1
			}
			if value.DefaultsStatus == "audit-pending" {
				fmt.Fprintln(stdout, localized(lang, "Semantic review recorded; resolve strict audit findings and confirm again.", "已记录语义审查；请解决严格审计问题后再次确认。"))
			}
		}
		if reviewErr != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(reviewErr.Error()))
		}
	}
	if reviewErr != nil {
		return 2
	}
	return value.ExitCode
}

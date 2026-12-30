package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/investment"
	"github.com/lcgyl/tenetora/internal/usageinsights"
)

func runInsights(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora insights", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	days := flags.Int("days", 90, "Lookback window1..365 / 回看天数1..365")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	month := flags.String("investment-month", "", "Monthly commit composition YYYY-MM / 月度提交构成")
	review := flags.String("investment-review", "", "Exact month/HEAD-bound sampled review / 绑定月份和HEAD的样本批注")
	head := flags.String("investment-head", "", "Pinned historical commit / 固定历史提交")
	flags.StringVar(&lang, "lang", lang, "en|zh")
	help := flags.Bool("help", false, "Help / 帮助")
	if flags.Parse(args) != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora insights [--path <project>] [--days <1..365>] [--investment-month YYYY-MM [--investment-review <file>] [--investment-head <commit>]] [--json]\nRead-only native observations. Commit counts do not measure effort or business value. / 只读原生观测；提交数不代表投入工时或业务价值。"); err != nil {
			return 1
		}
		return 0
	}
	fail := func(err error) int {
		message := inputguard.RedactOutput(err.Error())
		if *output {
			if json.NewEncoder(stdout).Encode(map[string]string{"status": "error", "error": message}) != nil {
				return 1
			}
		} else {
			fmt.Fprintln(stderr, message)
		}
		return 2
	}
	if flags.NArg() != 0 || *days < 1 || *days > 365 || lang != "en" && lang != "zh" {
		return fail(errors.New("insights arguments or days are invalid"))
	}
	if *month == "" && (*review != "" || *head != "") {
		return fail(errors.New("--investment-review/--investment-head require --investment-month"))
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err)
	}
	if *month != "" {
		result, err := investment.Monthly(ctx, selected, investment.Options{Month: *month, Revision: *head, ReviewFile: *review})
		if err != nil {
			return fail(err)
		}
		if *output {
			if json.NewEncoder(stdout).Encode(result) != nil {
				return 1
			}
		} else {
			if _, err := fmt.Fprintf(stdout, "%s: %s UTC\n%s: %s\n%s: %s; %s: %d\n", localized(lang, "Monthly commit mix", "月度提交构成"), result.Month, localized(lang, "Observed HEAD", "观测HEAD"), result.SubjectHead, localized(lang, "Data", "数据"), result.Status, localized(lang, "Commits", "提交"), result.CommitsObserved); err != nil {
				return 1
			}
			keys := []string{}
			for key := range result.ExclusiveCounts {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				label := key
				if lang == "zh" {
					label = map[string]string{"capability": "能力", "distribution": "分发基建", "debt": "还债", "repair": "修复", "unknown": "未知", "multi": "多类"}[key]
				}
				if _, err := fmt.Fprintf(stdout, "- %s: %d\n", label, result.ExclusiveCounts[key]); err != nil {
					return 1
				}
			}
			if _, err := fmt.Fprintf(stdout, "%s: %d; human=%d agent=%d (%s)\n", localized(lang, "Sample annotations", "样本批注"), result.SampledReview.Annotated, result.SampledReview.ByReviewerKind["human"], result.SampledReview.ByReviewerKind["agent"], localized(lang, "caller-declared", "由调用者声明来源")); err != nil {
				return 1
			}
			if _, err := fmt.Fprintln(stdout, localized(lang, "Labels are review hints; effort and business value remain unavailable.", "分类只是复核提示；投入工时和业务价值不可推算。")); err != nil {
				return 1
			}
		}
		return 0
	}
	store, err := governance.OpenProjectRoot(selected)
	if err != nil {
		return fail(err)
	}
	defer store.Close()
	result, err := usageinsights.Read(ctx, store, *days, time.Now().UTC())
	if err != nil && result == nil {
		return fail(err)
	}
	if err != nil {
		result["error"] = "native observation source could not be validated"
	}
	if *output {
		if json.NewEncoder(stdout).Encode(result) != nil {
			return 1
		}
	} else {
		if _, printErr := fmt.Fprintf(stdout, "%s: %v; %s: %d\n", localized(lang, "Insights data", "观测数据"), result["status"], localized(lang, "Window days", "回看天数"), *days); printErr != nil {
			return 1
		}
		quality, _ := result["data_quality"].(map[string]any)
		events, seenDays := 0, 0
		if n, ok := quality["events_in_window"].(int); ok {
			events = n
		}
		if n, ok := quality["distinct_days"].(int); ok {
			seenDays = n
		}
		if _, printErr := fmt.Fprintf(stdout, "%s: %d; %s: %d\n", localized(lang, "Events", "事件"), events, localized(lang, "Distinct days", "观测天数"), seenDays); printErr != nil {
			return 1
		}
		timing, _ := result["hook_timing"].(hookmetrics.Snapshot)
		if _, printErr := fmt.Fprintf(stdout, "%s: %s; samples=%d failed=%d over_budget=%d\n", localized(lang, "Hook timing", "Hook耗时"), timing.Status, timing.Samples, timing.Failed, timing.OverSoftBudget); printErr != nil {
			return 1
		}
	}
	if err != nil || result["status"] == "missing" || result["status"] == "invalid-data" {
		return 2
	}
	return 0
}

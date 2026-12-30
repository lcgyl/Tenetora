package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/runtimebenchmark"
)

func runBenchmark(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora benchmark", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	flags.BoolVar(output, "j", false, "JSON output / JSON输出")
	var options runtimebenchmark.Options
	flags.BoolVar(&options.Hooks, "hooks", false, "Actual owned launcher replay / 实际受管launcher重放")
	flags.IntVar(&options.Samples, "samples", 10, "Cold/warm pairs per event1..100 / 每事件冷暖对1..100")
	flags.StringVar(&options.HookPlatform, "hook-platform", "codex", "claude|codex")
	flags.Float64Var(&options.SoftBudgetMS, "soft-budget-ms", 1000, "Positive soft budget / 正数软预算")
	flags.BoolVar(&options.IncludeRefresh, "include-refresh", false, "Also run refresh diff; may write review artifacts / 额外执行refresh diff，可能写复核产物")
	flags.BoolVar(&options.Write, "write", false, "Append native benchmark history / 写原生benchmark历史")
	flags.BoolVar(&options.KeepGoing, "keep-going", false, "Continue after measured failure / 测量失败后继续")
	help := flags.Bool("help", false, "Help / 帮助")
	if flags.Parse(args) != nil {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora benchmark [-p <project>] [--hooks --samples <1..100> --hook-platform claude|codex --soft-budget-ms <1000>] [--include-refresh] [--write] [--keep-going] [--json]\nMeasurements execute real native subprocesses. Replay does not prove host dispatch or model latency. / 测量运行真实原生子进程；重放不证明宿主分发或模型耗时。"); err != nil {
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
	if flags.NArg() != 0 {
		return fail(errors.New("unexpected benchmark argument"))
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return fail(err)
	}
	options.Executable, err = os.Executable()
	if err != nil {
		return fail(err)
	}
	if options.Hooks {
		homes, err := installationHomes()
		if err != nil {
			return fail(err)
		}
		options.NativeHome = homes.RuntimeHome
	}
	result, operationErr := runtimebenchmark.Run(ctx, selected, options)
	if *output {
		fields := map[string]any{}
		raw, _ := json.Marshal(result)
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		if operationErr != nil {
			fields["measurement_status"] = result.Status
			fields["status"] = "error"
			fields["error"] = inputguard.RedactOutput(operationErr.Error())
		}
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s; total_ms=%.3f\n", localized(lang, "Native benchmark", "原生benchmark"), result.Status, result.TotalMS); err != nil {
			return 1
		}
		for _, step := range result.Steps {
			if _, err := fmt.Fprintf(stdout, "- %s: %.3fms; exit=%d; clean=%t; stdout=%dB stderr=%dB\n", step.Name, step.DurationMS, step.ReturnCode, step.ProcessTreeClean, step.StdoutBytes, step.StderrBytes); err != nil {
				return 1
			}
		}
		if result.Hooks != nil {
			for _, group := range result.Hooks.Summary {
				if _, err := fmt.Fprintf(stdout, "- %s %s: n=%d p50=%.3fms p95=%.3fms failed=%d over_budget=%d\n", group.Mode, group.CacheState, group.Samples, group.P50MS, group.P95MS, group.Failed, group.OverSoftBudget); err != nil {
					return 1
				}
			}
			if _, err := fmt.Fprintln(stdout, localized(lang, "Replay measures the inspected native launcher; host dispatch and model latency are not measured.", "重放测量受检原生launcher；宿主分发和模型耗时未测量。")); err != nil {
				return 1
			}
		}
		if result.History != nil {
			if _, err := fmt.Fprintf(stdout, "%s: %s; committed=%t\n", localized(lang, "Benchmark history", "Benchmark历史"), result.History.Status, result.History.OperationCommitted); err != nil {
				return 1
			}
		}
		if operationErr != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(operationErr.Error()))
		}
	}
	if operationErr != nil {
		if errors.Is(operationErr, runtimebenchmark.ErrMeasuredFailure) {
			return 1
		}
		return 2
	}
	if result.Status != "pass" {
		return 1
	}
	return 0
}

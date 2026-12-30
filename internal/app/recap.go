package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/projectrecap"
)

func runRecap(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora recap", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	write := flags.Bool("write", false, "Write fixed recap/progress artifacts / 写入固定回顾产物")
	flags.BoolVar(write, "w", false, "Write recap / 写入回顾")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	flags.BoolVar(output, "j", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Help / 帮助")
	if flags.Parse(args) != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected recap arguments. / recap 参数多余。")
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora recap [-p <project>] [-w|--write] [-j|--json]\nA recap observes shared validation/audit; writing it does not certify quality or goal completion. / 回顾读取真实验证和审计；写入报告不代表质量通过或目标完成。"); err != nil {
			return 1
		}
		return 0
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	value, operationErr := projectrecap.Recap(ctx, selected, projectrecap.Options{Now: time.Now(), Write: *write})
	if *output {
		raw, err := json.Marshal(value)
		if err != nil {
			return 2
		}
		var fields map[string]any
		if json.Unmarshal(raw, &fields) != nil {
			return 2
		}
		if operationErr != nil {
			fields["error"] = inputguard.RedactOutput(operationErr.Error())
		}
		changed := false
		if json.NewEncoder(stdout).Encode(redactPlanData(fields, &changed)) != nil {
			return 1
		}
	} else {
		if value.Audit.Format != "" {
			raw, err := projectrecap.Markdown(value)
			if err == nil {
				if _, err := stdout.Write(raw); err != nil {
					return 1
				}
			}
		}
		if value.WriteResult != nil {
			if _, err := fmt.Fprintf(stdout, "\n%s: %s; committed=%t\n", localized(lang, "Recap publication", "回顾写入"), value.WriteResult.Status, value.WriteResult.OperationCommitted); err != nil {
				return 1
			}
			for _, path := range value.Written {
				if _, err := fmt.Fprintln(stdout, "- "+inputguard.RedactOutput(path)); err != nil {
					return 1
				}
			}
			if maintenance := value.WriteResult.Maintenance; maintenance != nil && maintenance.Status == "partial" {
				for _, warning := range maintenance.Warnings {
					fmt.Fprintln(stderr, inputguard.RedactOutput(warning))
				}
			}
		}
		if operationErr != nil {
			fmt.Fprintln(stderr, inputguard.RedactOutput(operationErr.Error()))
		}
	}
	if operationErr != nil {
		return 2
	}
	return value.ExitCode
}

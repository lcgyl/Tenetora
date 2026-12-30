package app

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
)

func governanceHome() (string, error) {
	if selected := os.Getenv("TENETORA_HOME"); selected != "" {
		return selected, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".tenetora"), nil
}
func expandSelectedDirectory(value string) (string, error) {
	if !strings.HasPrefix(value, "~") {
		return value, nil
	}
	head, tail, slash := strings.Cut(value, "/")
	var home string
	if head == "~" {
		selected, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = selected
	} else {
		account, err := user.Lookup(strings.TrimPrefix(head, "~"))
		if err != nil {
			return "", err
		}
		home = account.HomeDir
	}
	if !slash {
		return home, nil
	}
	return home + string(filepath.Separator) + filepath.FromSlash(tail), nil
}

func runMigrate(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora migrate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Selected project / 所选项目")
	flags.StringVar(root, "p", ".", "Selected project / 所选项目")
	check := flags.Bool("check", false, "Read-only classification / 只读分类")
	plan := flags.Bool("plan", false, "Read-only migration plan / 只读迁移方案")
	apply := flags.Bool("apply", false, "Apply reviewed migration / 应用已审阅迁移")
	allowMixed := flags.Bool("allow-mixed", false, "Explicitly approved mixed content / 已明确审阅混合内容")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora migrate [--check|--plan|--apply] [-p <project>] [--allow-mixed] [--json]")
		return 0
	}
	count := 0
	for _, v := range []bool{*check, *plan, *apply} {
		if v {
			count++
		}
	}
	if flags.NArg() != 0 || count > 1 {
		fmt.Fprintln(stderr, "Choose at most one migration action.")
		return 2
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	home, err := governanceHome()
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	home, err = expandSelectedDirectory(home)
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	if *apply {
		result, err := governance.ApplyLegacyMigration(ctx, selected, home, *allowMixed, time.Now())
		if *jsonOutput {
			if encodeErr := json.NewEncoder(stdout).Encode(result); encodeErr != nil {
				return 1
			}
		} else {
			if _, writeErr := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Governance migration", "治理迁移"), result.Status); writeErr != nil {
				fmt.Fprintf(stderr, "Migration result: %s; applied=%t; output: %v\n", result.Status, result.Applied, writeErr)
				return 1
			}
			if result.JournalStatus == "warning" {
				if _, writeErr := fmt.Fprintln(stdout, localized(lang, "Migration result retained; the machine migration journal could not be recorded.", "迁移结果已保留；机器迁移日志暂时无法记录。")); writeErr != nil {
					return 1
				}
			} else if result.JournalStatus == "recorded-warning" {
				if _, writeErr := fmt.Fprintln(stdout, localized(lang, "Migration result retained; the machine migration journal was committed with a persistence or cleanup warning. Retry the same command to recover the journal.", "迁移结果已保留；机器迁移日志已提交，但持久化或清理仍有告警。请重试原命令恢复日志。")); writeErr != nil {
					return 1
				}
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return 0
	}
	value, err := governance.Classify(ctx, selected, home)
	if err != nil {
		return operationError(stdout, stderr, *jsonOutput, err)
	}
	var output any = value
	if *plan {
		output = map[string]any{"classification": value, "plan": governance.Plan(value)}
	}
	if *jsonOutput {
		raw, _ := json.Marshal(output)
		var fields any
		if json.Unmarshal(raw, &fields) != nil {
			return 1
		}
		changed := false
		fields = redactPlanData(fields, &changed)
		if json.NewEncoder(stdout).Encode(fields) != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s (%s)\n", localized(lang, "Governance classification", "治理分类"), value.Status, value.Code); err != nil {
			return 1
		}
		if *plan {
			if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Plan", "方案"), governance.Plan(value).Action); err != nil {
				return 1
			}
		}
	}
	// Historical --check/--plan exit0 means inspection completed; consumers must
	// inspect status/plan fields. It is not a readiness or operation approval.
	return 0
}

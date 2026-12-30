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
)

func onboardingReminderText(value governance.OnboardingObservation, lang string) string {
	if !value.ShouldRemind {
		return ""
	}
	state := value.State
	if state != "migration-needed" && state != "review-required" {
		state = "unseen"
	}
	pair := onboardingMessages[state]
	return localized(lang, pair[0], pair[1])
}

func runOnboarding(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora onboarding", flag.ContinueOnError)
	flags.SetOutput(stderr)
	decline := flags.Bool("decline", false, "Stop reminders for an uninitialized project / 停止未初始化项目提醒")
	dismiss := flags.Bool("dismiss", false, "Stop unresolved governance reminders / 停止待处理治理提醒")
	root := flags.String("path", ".", "Project path / 项目路径")
	flags.StringVar(root, "p", ".", "Project path / 项目路径")
	tool := flags.String("tool", "generic", "Host tool / 宿主工具")
	home := flags.String("home", "", "Managed home / 受管home")
	output := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Help / 帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora onboarding (--decline|--dismiss) [--path <project>] [--tool <tool>] [--home <managed-home>] [--json]")
		return 0
	}
	if flags.NArg() != 0 || *decline == *dismiss {
		fmt.Fprintln(stderr, localized(lang, "Choose exactly one onboarding decision.", "请选择一个明确的onboarding决定。"))
		return 2
	}
	selected, err := expandSelectedDirectory(*root)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	if *home == "" {
		*home, err = governanceHome()
		if err != nil {
			return operationError(stdout, stderr, *output, err)
		}
	}
	*home, err = expandSelectedDirectory(*home)
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		return operationError(stdout, stderr, *output, err)
	}
	action := "declined"
	if *dismiss {
		action = "dismissed"
	}
	value, err := governance.SetOnboardingDecision(ctx, *home, selected, *tool, userHome, action, time.Now())
	if err != nil {
		if *output {
			fields := map[string]any{}
			raw, _ := json.Marshal(value)
			json.Unmarshal(raw, &fields)
			fields["status"], fields["message"] = "error", inputguard.RedactOutput(err.Error())
			json.NewEncoder(stdout).Encode(fields)
		} else {
			fmt.Fprintf(stderr, "%s: %s; committed=%t; revision=%d\n%s\n", localized(lang, "Onboarding decision", "Onboarding决定"), value.Action, value.OperationCommitted, value.Revision, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	if *output {
		if err := json.NewEncoder(stdout).Encode(value); err != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Onboarding decision", "Onboarding决定"), value.Action); err != nil {
			return 1
		}
	}
	return 0
}

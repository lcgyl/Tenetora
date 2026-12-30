package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/inputguard"
)

type environmentFlags struct {
	root, tools, scope                        string
	json, help, verbose, fix                  bool
	acknowledge, unacknowledge, reason, owner string
	expires                                   int
	output                                    string
	force                                     bool
}

func parseEnvironmentFlags(command string, args []string, stderr io.Writer) (environmentFlags, error) {
	value := environmentFlags{root: ".", tools: "auto", scope: "global", expires: 30}
	flags := flag.NewFlagSet("tenetora "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&value.root, "path", ".", "Project directory / 项目目录")
	flags.StringVar(&value.root, "p", ".", "Project directory / 项目目录")
	flags.StringVar(&value.tools, "tools", "auto", "auto, all or comma-separated tools / 工具列表")
	flags.StringVar(&value.tools, "t", "auto", "Tools / 工具")
	flags.StringVar(&value.scope, "scope", "global", "global, project or both / 检查范围")
	flags.StringVar(&value.scope, "s", "global", "Inspection scope / 检查范围")
	flags.BoolVar(&value.json, "json", false, "JSON output / JSON输出")
	if command != "diagnostics" {
		flags.BoolVar(&value.json, "j", false, "JSON output / JSON输出")
	}
	flags.BoolVar(&value.help, "help", false, "Help / 帮助")
	switch command {
	case "status":
		flags.BoolVar(&value.verbose, "verbose", false, "Show technical findings / 显示详细问题")
		flags.StringVar(&value.acknowledge, "acknowledge", "", "Current finding to acknowledge / 确认当前问题")
		flags.StringVar(&value.unacknowledge, "unacknowledge", "", "Owned acknowledgement to remove / 移除确认")
		flags.StringVar(&value.reason, "reason", "", "One-line reason / 单行原因")
		flags.StringVar(&value.owner, "owner-id", "", "Acknowledgement owner / 确认操作者")
		flags.IntVar(&value.expires, "expires-days", 30, "Acknowledgement lifetime / 确认天数")
	case "doctor":
		flags.BoolVar(&value.fix, "fix", false, "Safe machine PATH repair / 安全PATH修复")
	case "diagnostics":
		flags.StringVar(&value.output, "output", "", "Explicit output ZIP / 输出ZIP")
		flags.BoolVar(&value.force, "force", false, "Replace selected output / 替换已选输出")
	}
	if err := flags.Parse(args); err != nil {
		return value, err
	}
	if flags.NArg() != 0 {
		return value, errors.New("unexpected environment query arguments")
	}
	if value.scope != "global" && value.scope != "project" && value.scope != "both" {
		return value, errors.New("invalid inspection scope")
	}
	if value.acknowledge != "" && value.unacknowledge != "" {
		return value, errors.New("acknowledge and unacknowledge are mutually exclusive")
	}
	return value, nil
}
func environmentOptions(value environmentFlags) (environmentstatus.Options, error) {
	homes, err := installationHomes()
	if err != nil {
		return environmentstatus.Options{}, err
	}
	root, err := expandSelectedDirectory(value.root)
	if err != nil {
		return environmentstatus.Options{}, err
	}
	environment := map[string]string{}
	for _, entry := range os.Environ() {
		if key, text, ok := strings.Cut(entry, "="); ok {
			environment[key] = text
		}
	}
	actor := control.Identity{}
	if environment["TENETORA_SESSION_ID"] != "" && environment["TENETORA_OWNER_ID"] != "" {
		actor = control.Identity{SessionID: environment["TENETORA_SESSION_ID"], OwnerID: environment["TENETORA_OWNER_ID"], ConversationID: environment["TENETORA_CONVERSATION_ID"], ContinuityID: environment["TENETORA_CONVERSATION_CONTINUITY_ID"], Tool: environment["TENETORA_TOOL"]}
	}
	options := environmentstatus.Options{Root: root, Homes: homes, Tools: strings.Split(value.tools, ","), Scope: value.scope, Now: time.Now().UTC(), Environment: environment, Identity: actor}
	options.ReadObservation = runtimeObservationReader(options)
	return options, nil
}
func environmentQueryFailure(out, errout io.Writer, jsonOutput bool, err error) int {
	if environmentstatus.IsSDKQueryRecoveryRequired(err) {
		if jsonOutput {
			_ = json.NewEncoder(out).Encode(map[string]any{"schema": environmentstatus.Schema, "status": "error", "query_status": environmentstatus.QueryRecoveryRequired, "recovery_required": true, "retained_query_scene": environmentstatus.RetainedSDKQueryScene(err), "error": inputguard.RedactOutput(err.Error())})
		} else {
			fmt.Fprintln(errout, inputguard.RedactOutput(err.Error()))
		}
		return 1
	}
	if jsonOutput {
		if json.NewEncoder(out).Encode(map[string]any{"schema": environmentstatus.Schema, "status": "error", "error": inputguard.RedactOutput(err.Error())}) != nil {
			return 1
		}
	} else {
		fmt.Fprintln(errout, inputguard.RedactOutput(err.Error()))
	}
	return 2
}
func writeEnvironmentReport(report environmentstatus.Report, value environmentFlags, lang string, out io.Writer) int {
	if value.json {
		if json.NewEncoder(out).Encode(report) != nil {
			return 1
		}
	} else if environmentstatus.RenderText(out, report, lang, value.verbose) != nil {
		return 1
	}
	return 0
}
func runEnvironmentStatus(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags, err := parseEnvironmentFlags("status", args, stderr)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	if flags.help {
		usage := "tenetora status [-p <project>] [-t auto|all|tools] [-s global|project|both] [-j|--json] [--verbose] [--acknowledge ID --reason TEXT | --unacknowledge ID]"
		options := localized(lang, "  -p, --path   Project directory (default: current directory)\n  -j, --json   Print machine-readable JSON",
			"  -p, --path   项目目录，默认使用当前目录\n  -j, --json   输出机器可读 JSON")
		if _, err := fmt.Fprintln(stdout, usage+"\n"+options); err != nil {
			return 1
		}
		return 0
	}
	options, err := environmentOptions(flags)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	if !prepareEnvironmentQueryLanguage(ctx, lang, stderr) {
		return 1
	}
	report, err := environmentstatus.Collect(ctx, options)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	if err := refineCommitHookStatus(ctx, options, &report); err != nil {
		return environmentQueryFailure(stdout, stderr, flags.json, err)
	}
	if flags.acknowledge != "" || flags.unacknowledge != "" {
		updated, publication, actionErr := applyStatusAcknowledgement(ctx, options, report, flags)
		if actionErr != nil {
			return acknowledgementQueryFailure(stdout, stderr, flags.json, publication, actionErr)
		}
		report = updated
		if err := refineCommitHookStatus(ctx, options, &report); err != nil {
			return environmentQueryFailure(stdout, stderr, flags.json, err)
		}
	}
	return writeEnvironmentReport(report, flags, lang, stdout)
}

// The environment collector reports unverified local source facts. The native
// producer refines exact current templates here, keeping ordinary decisions
// separate from runtime identity and preserving unrelated diagnostics.
func refineCommitHookStatus(ctx context.Context, options environmentstatus.Options, report *environmentstatus.Report) error {
	options.Root = report.Root
	status, err := githooks.StatusFromSnapshot(ctx, githooks.Options{Root: options.Root, Homes: options.Homes, Environment: options.Environment, Now: options.Now}, report.CommitHook)
	if err != nil {
		return err
	}
	report.CommitHook.Scope, report.CommitHook.Shared = status.Git.Scope, status.Git.Shared
	if !status.Installed {
		return nil
	}
	report.CommitHook.Status = "installed"
	report.CommitHook.Counts["native_configured"] = 2
	for index := range report.CommitHook.Hooks {
		if status.Hooks[report.CommitHook.Hooks[index].Name].Configured {
			report.CommitHook.Hooks[index].Status = "native-configured"
		}
	}
	filtered := report.Findings[:0]
	for _, finding := range report.Findings {
		if finding.Code != "commit-hooks-installation-incomplete" && finding.Code != "commit-hooks-decision-pending" && finding.Code != "commit-hooks-deferred" {
			filtered = append(filtered, finding)
		}
	}
	report.Findings = filtered
	report.Health = environmentstatus.HealthSummary(*report)
	return nil
}

func prepareEnvironmentQueryLanguage(ctx context.Context, lang string, stderr io.Writer) bool {
	if _, err := persistQueryLanguage(ctx, lang); err != nil {
		if _, writeErr := fmt.Fprintln(stderr, localized(lang, "Language preference persistence could not be confirmed; selected query language retained.", "语言偏好保存状态无法确认，当前查询继续使用所选语言。")); writeErr != nil {
			return false
		}
	}
	return true
}

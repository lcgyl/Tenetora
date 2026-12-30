package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/lcgyl/tenetora/internal/guardrails"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func runAll(ctx context.Context, args []string, lang string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora run-all", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Project directory / 项目目录")
	flags.StringVar(root, "p", ".", "Project directory / 项目目录")
	runner := flags.String("runner", "go", "Native Go runner; auto/python/shell are compatibility aliases / 原生Go，兼容旧选择名称")
	timeout := flags.Duration("hook-timeout", 60*time.Second, "Per custom hook timeout / 单个自定义hook时限")
	jsonOutput := flags.Bool("json", false, "JSON output / JSON输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	var only alignmentStrings
	flags.Var(&only, "only", "secret, local-path, stale-doc, test-framework or dependency-version; custom hooks still run")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora run-all [--path <project>] [--only <check>] [--runner go|auto|python|shell] [--hook-timeout 60s] [--json]\nAll baseline checks run natively. User custom .py/.sh hooks require their explicit project tools; missing tools fail.")
		return 0
	}
	if flags.NArg() != 0 || *runner != "go" && *runner != "auto" && *runner != "python" && *runner != "shell" {
		fmt.Fprintln(stderr, "Invalid native guardrail runner arguments. / 原生护栏参数无效。")
		return 2
	}
	return renderGuardrails(ctx, *root, guardrails.Options{Only: []string(only), HookTimeout: *timeout}, lang, *runner, *jsonOutput, false, stdout, stderr)
}

func renderGuardrails(ctx context.Context, root string, options guardrails.Options, lang, runner string, jsonOutput, asGuard bool, stdout, stderr io.Writer) int {
	var observer *rulesGuardObserver
	var observation rulesGuardObservation
	if asGuard {
		var err error
		observer, err = prepareRulesGuardObserver(ctx, root)
		if err != nil {
			return renderRulesGuardObservationError(lang, jsonOutput, "not-run", "guard-action-history-unavailable", rulesGuardObservation{Status: "unavailable", Code: "guard-action-history-unavailable"}, guardrails.Result{}, err, stdout, stderr)
		}
		defer observer.store.Close()
	}
	result, err := guardrails.Run(ctx, root, options)
	result.Runner, result.RequestedRunner = "go", runner
	if asGuard {
		var recordErr error
		observation, recordErr = observer.record(ctx, result, err)
		if recordErr != nil {
			checksStatus := result.Status
			if err != nil {
				checksStatus = "error"
			}
			return renderRulesGuardObservationError(lang, jsonOutput, checksStatus, "guard-action-record-failed", observation, result, errors.Join(err, recordErr), stdout, stderr)
		}
		if err != nil {
			return renderRulesGuardObservationError(lang, jsonOutput, "error", "rules-guard-check-error", observation, result, err, stdout, stderr)
		}
	}
	if err != nil {
		if jsonOutput {
			json.NewEncoder(stdout).Encode(map[string]any{"status": "error", "message": err.Error(), "runner": result.Runner, "requested_runner": result.RequestedRunner, "checks": result.Checks, "custom_hooks": result.Hooks})
		} else {
			fmt.Fprintln(stderr, err)
		}
		if asGuard {
			return 1
		}
		return 2
	}
	if jsonOutput {
		if asGuard {
			err = json.NewEncoder(stdout).Encode(map[string]any{"format": "tenetora-go-rules-guard-v1", "action": "rules", "status": result.Status, "checks": []map[string]string{{"name": "run-all", "status": result.Status}}, "guardrails": result, "observation": observation})
		} else {
			result.Action = "run-all"
			err = json.NewEncoder(stdout).Encode(result)
		}
	} else {
		if runner == "python" || runner == "shell" {
			fmt.Fprintln(stdout, localized(lang, "Built-in checks use the native Go runner. Custom checks use their declared interpreters.", "内置检查由 Go 运行，自定义检查使用各自声明的解释器。"))
		}
		for _, check := range result.Checks {
			fmt.Fprintf(stdout, "%s: %s\n", check.Name, check.Status)
		}
		for _, finding := range result.Findings {
			fmt.Fprintf(stdout, "%s %q:%d %s\n", finding.Check, finding.Path, finding.Line, finding.Code)
		}
		for _, hook := range result.Hooks {
			fmt.Fprintf(stdout, "custom hook %q: %s (exit=%d)\n", hook.Path, hook.Status, hook.ExitCode)
			if hook.Output != "" {
				fmt.Fprintln(stdout, hook.Output)
			}
		}
		_, err = fmt.Fprintf(stdout, "%s: %s\n", localized(lang, "Guardrails", "护栏检查"), result.Status)
		if err == nil && asGuard && observation.Status == "not-applicable" {
			_, err = fmt.Fprintln(stdout, localized(lang, "Activity was not recorded: native project governance is not initialized.", "未记录使用情况：项目尚未原生初始化。"))
		}
	}
	if err != nil {
		return 1
	}
	if result.Status == "pass" {
		return 0
	}
	if asGuard {
		return 1
	}
	if result.ExitCode != 0 {
		return result.ExitCode
	}
	return 1
}

type rulesGuardObservation struct {
	Status string `json:"status"`
	Code   string `json:"code"`
}

type rulesGuardObserver struct {
	store       *safeio.Store
	root        fs.FileInfo
	initialized bool
}

// Only the actual rules guard command reaches this observer. Native scans,
// library Run and run-all remain non-recording. Existing history must be
// readable before a project hook can run, matching the original guard gate.
func prepareRulesGuardObserver(ctx context.Context, root string) (*rulesGuardObserver, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := safeio.Open(root)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			store.Close()
		}
	}()
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return nil, errors.New("project governance is missing or unsafe")
	}
	info, err := store.RootInfo()
	if err != nil {
		return nil, err
	}
	observer := &rulesGuardObserver{store: store, root: info}
	native, err := store.EntryKind(stateformat.Directory)
	if errors.Is(err, fs.ErrNotExist) {
		keep = true
		return observer, nil
	}
	if err != nil || !native.IsDir() {
		return nil, errors.New("existing native state namespace is unsafe or unavailable")
	}
	if err := observer.validateMarker(); err != nil {
		return nil, err
	}
	if _, err := history.ReadRetained(ctx, store); err != nil {
		return nil, err
	}
	observer.initialized = true
	keep = true
	return observer, nil
}

func (o *rulesGuardObserver) validateMarker() error {
	raw, err := o.store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return fmt.Errorf("existing native state marker is missing or unreadable; advisory recording cannot initialize or repair it: %w", err)
	}
	return stateformat.Validate(raw, o.store)
}

func (o *rulesGuardObserver) record(ctx context.Context, result guardrails.Result, checkErr error) (rulesGuardObservation, error) {
	if !o.initialized {
		return rulesGuardObservation{Status: "not-applicable", Code: "native-state-uninitialized"}, nil
	}
	unconfirmed := rulesGuardObservation{Status: "unconfirmed", Code: "guard-action-record-failed"}
	if err := ctx.Err(); err != nil {
		return unconfirmed, err
	}
	live, err := os.Stat(o.store.Path())
	if err != nil || !os.SameFile(o.root, live) {
		return unconfirmed, errors.New("selected project root changed before guard activity recording")
	}
	if err := o.validateMarker(); err != nil {
		return unconfirmed, err
	}
	status := result.Status
	if checkErr != nil {
		status = "error"
	}
	names := []string{}
	statuses := []map[string]string{}
	for _, check := range result.Checks {
		names = append(names, check.Name)
		statuses = append(statuses, map[string]string{"name": check.Name, "status": check.Status})
	}
	// The stable owner identifies this component, never the invoking person or
	// AI session. No findings, command text, paths, outputs or proofs enter the
	// advisory event; it cannot stand in for observed verification evidence.
	data, _ := json.Marshal(map[string]any{"action": "rules", "status": status, "checks": names, "check_statuses": statuses, "custom_hook_count": len(result.Hooks), "source": "tenetora guard", "attribution": "component-observation-not-user-approval"})
	if _, err := history.Append(ctx, o.store, "guardrails-observer", "", "guard-action", data); err != nil {
		return unconfirmed, err
	}
	return rulesGuardObservation{Status: "recorded", Code: "guard-action-recorded"}, nil
}

func renderRulesGuardObservationError(lang string, jsonOutput bool, checksStatus, code string, observation rulesGuardObservation, result guardrails.Result, err error, stdout, stderr io.Writer) int {
	message := inputguard.RedactOutput(err.Error())
	if jsonOutput {
		payload := map[string]any{"format": "tenetora-go-rules-guard-v1", "action": "rules", "status": "error", "checks_status": checksStatus, "code": code, "message": message, "observation": observation}
		if result.Format != "" {
			payload["guardrails"] = result
		}
		json.NewEncoder(stdout).Encode(payload)
	} else {
		fmt.Fprintf(stderr, "%s: %s; %s: %s\n", localized(lang, "Checks", "检查"), checksStatus, localized(lang, "Activity recording", "使用记录"), observation.Status)
		fmt.Fprintln(stderr, message)
	}
	return 1
}

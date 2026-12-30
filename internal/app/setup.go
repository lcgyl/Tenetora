package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func runSetup(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) (exitCode int) {
	if os.Getenv("TENETORA_BOOTSTRAP_RUNTIME_LOG") == "1" {
		consoleError := stderr
		var diagnostics *installBootstrapLog
		diagnostics, stdout, stderr = captureInstallBootstrapLog(stdout, stderr)
		ctx = context.WithValue(ctx, runtimeSetupLogKey{}, diagnostics)
		defer func() {
			diagnostics.finish(ctx, installregistry.Homes{RuntimeHome: diagnostics.runtimeHome}, lang, consoleError, exitCode)
		}()
	}
	if indexSetupRequested(args) {
		return runSetupIndex(ctx, args, lang, stdout, stderr)
	}
	if archiveSetupRequested(args) {
		return runSetupArchive(ctx, args, lang, stdout, stderr)
	}
	if pathSetupRequested(args) {
		return runSetupPath(ctx, args, lang, stdout, stderr)
	}
	runtimeOnly := false
	for _, arg := range args {
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--runtime-only", "--source-dir", "--home", "--sha256":
			runtimeOnly = true
		}
	}
	if !runtimeOnly {
		return runSetupGuide(ctx, args, lang, stdin, stdout, stderr)
	}
	flags := flag.NewFlagSet("tenetora setup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	only := flags.Bool("runtime-only", false, "Install the native runtime only; no host integration / 仅安装原生运行时")
	source := flags.String("source-dir", "", "Verified prebuilt bundle / 已构建候选目录")
	home := flags.String("home", "", "Explicit new or owned Go runtime home / 明确的新目录或受管 Go 运行时目录")
	sha := flags.String("sha256", "", "Expected manifest SHA256 / manifest 预期摘要")
	dryRun := flags.Bool("dry-run", false, "Verify the runtime source without installation / 仅验证运行时来源，不安装")
	output := flags.Bool("json", false, "JSON output / JSON 输出")
	help := flags.Bool("help", false, "Show help / 显示帮助")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		fmt.Fprintln(stdout, "tenetora setup --runtime-only --source-dir <bundle> --home <runtime-home> --sha256 <manifest-sha256> [--dry-run] [--json]")
		return 0
	}
	if !*only || *source == "" || *home == "" || *sha == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, localized(lang, "Only explicit runtime-only setup of a verified prebuilt bundle is implemented.", "当前仅支持明确选择 runtime-only 的预构建运行时安装。"))
		return 2
	}
	if *dryRun {
		bundle, err := nativeinstall.Verify(*source, *sha)
		if err != nil {
			return setupRuntimeError(stdout, stderr, *output, err)
		}
		platformResource, _, err := tenetora.PlatformResource()
		if err != nil || bundle.Manifest.PlatformResourceSHA256 != platformResource {
			return setupRuntimeError(stdout, stderr, *output, errors.New("native bundle resource contract does not match this bootstrap runtime"))
		}
		if err := ctx.Err(); err != nil {
			return setupRuntimeError(stdout, stderr, *output, err)
		}
		target, err := filepath.Abs(*home)
		if err != nil || target == filepath.Dir(target) {
			return setupRuntimeError(stdout, stderr, *output, errors.New("invalid runtime home"))
		}
		// The bootstrap follows this source verification with the existing
		// install --dry-run surface plan. This response never claims that the
		// runtime or integrations were installed, or that a target is owned.
		if *output {
			if err := json.NewEncoder(stdout).Encode(map[string]any{"status": "verified", "dry_run": true, "source_verified": true, "target_writes": false, "target_home": target, "target_assessment": "not-requested", "version": bundle.Manifest.Version, "manifest_sha256": bundle.ManifestSHA256, "source_sha256": bundle.Manifest.SourceSHA256, "host_integrations": "not-requested", "authorization_eligible": false}); err != nil {
				return 1
			}
		} else if _, err := fmt.Fprintln(stdout, localized(lang, "Native runtime source verified; no installation changes made.", "原生运行时来源已验证；未写入安装变更。")); err != nil {
			return 1
		}
		return 0
	}
	result, err := setupNativeRuntime(ctx, *source, *home, *sha)
	if err != nil {
		return setupRuntimeResultError(stdout, stderr, *output, result, err)
	}
	if *output {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return 1
		}
	} else {
		if _, err := fmt.Fprintf(stdout, "%s: %s\n%s\n", localized(lang, "Native runtime", "原生运行时"), result.Status, localized(lang, "Host integrations were not requested.", "本次未请求安装宿主集成。")); err != nil {
			return 1
		}
	}
	return 0
}

func runSetupGuide(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tenetora setup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	selected := environmentFlags{scope: "global", verbose: true}
	for _, name := range []string{"path", "p"} {
		flags.StringVar(&selected.root, name, ".", "Project directory")
	}
	for _, name := range []string{"tools", "t"} {
		flags.StringVar(&selected.tools, name, "auto", "Tools")
	}
	help := flags.Bool("help", false, "Show help")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	if *help {
		if _, err := fmt.Fprintln(stdout, "tenetora setup [-p <project>] [-t auto|all|tools]"); err != nil {
			return 1
		}
		return 0
	}
	output, _ := stdout.(*os.File)
	if !hooksInteractive(stdin) || output == nil || !hooksInteractive(output) {
		fmt.Fprintln(stderr, localized(lang, "setup requires an interactive terminal. For automation, use tenetora status, install, update or init.",
			"setup 需要交互式终端。自动化请使用 tenetora status、install、update 或 init。"))
		return 2
	}
	options, err := environmentOptions(selected)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, false, err)
	}
	report, err := environmentstatus.Collect(ctx, options)
	if err != nil {
		return environmentQueryFailure(stdout, stderr, false, err)
	}
	if err := refineCommitHookStatus(ctx, options, &report); err != nil {
		return environmentQueryFailure(stdout, stderr, false, err)
	}
	if code := writeEnvironmentReport(report, selected, lang, stdout); code != 0 {
		return code
	}
	if _, err := fmt.Fprintln(stdout, localized(lang, "Run an explicit tenetora install, update or init command to make changes.",
		"如需应用更改，请显式运行 tenetora install、update 或 init。")); err != nil {
		return 1
	}
	return 0
}

// The installer can return known installation facts together with an ordinary
// finalizer/close error. Those facts and typed publication outcomes are separate
// inputs: neither may be erased, and Result strings never imply durability.
func setupRuntimeError(stdout, stderr io.Writer, jsonOutput bool, err error) int {
	return setupRuntimeResultError(stdout, stderr, jsonOutput, nativeinstall.Result{}, err)
}

func setupRuntimeResultError(stdout, stderr io.Writer, jsonOutput bool, result nativeinstall.Result, err error) int {
	if jsonOutput {
		json.NewEncoder(stdout).Encode(setupRuntimeFailureValue(result, err))
	} else {
		fmt.Fprintln(stderr, err.Error())
		writeSetupRuntimeKnownFacts(stderr, result, err)
	}
	return 1
}

type machineUpgradeCompletionError struct {
	cause  error
	result installmachine.Result
}

func (e *machineUpgradeCompletionError) Error() string { return e.cause.Error() }
func (e *machineUpgradeCompletionError) Unwrap() error { return e.cause }

func setupRuntimeFailureValue(result nativeinstall.Result, err error) map[string]any {
	value := map[string]any{"status": "error"}
	var handoff interface {
		error
		HandoffCreated() bool
	}
	if errors.As(err, &handoff) {
		value["handoff_created"] = handoff.HandoffCreated()
	}
	if err != nil {
		value["message"] = err.Error()
	}
	if result != (nativeinstall.Result{}) {
		value["installation_result"] = result
	}
	var storeError *nativeinstall.StoreError
	storeOutcome := result.StoreOutcome
	if errors.As(err, &storeError) {
		storeOutcome = &storeError.Outcome
	}
	if storeOutcome != nil {
		value["store_outcome"] = (*storeOutcome)
		value["source_verified"] = (*storeOutcome).SourceVerified
		value["target_writes"] = (*storeOutcome).TargetWrites
		value["release_published"] = (*storeOutcome).ReleasePublished
		value["published"] = (*storeOutcome).Published
		value["committed"] = (*storeOutcome).Committed
		value["durable"] = (*storeOutcome).Durable
		value["recovery_required"] = (*storeOutcome).RecoveryRequired
		value["recovery_path"] = (*storeOutcome).RecoveryPath
		value["phase"] = (*storeOutcome).Phase
	}
	var uncertain interface {
		error
		TargetWritesUncertain() bool
	}
	if errors.As(err, &uncertain) {
		value["maybe_target_writes"] = uncertain.TargetWritesUncertain()
		if uncertain.TargetWritesUncertain() && (storeOutcome == nil || !storeOutcome.TargetWrites) {
			value["target_writes"] = nil
		}
	}
	var publication *safeio.PrivateRuntimeError
	if errors.As(err, &publication) {
		out := publication.Outcome
		if storeOutcome != nil {
			value["initial_runtime_publication"] = out
		} else {
			value["published"] = out.Published
			value["durable"] = out.Durable
			value["recovery_required"] = out.RecoveryRequired
			value["recovery_path"] = out.Stage
		}
	}
	var completion *machineUpgradeCompletionError
	if errors.As(err, &completion) {
		value["recovery_required"] = true
		value["phase"] = "machine-completion"
		if completion.result.Format == installmachine.Format {
			value["machine_result"] = completion.result
		}
		if completion.result.RecoveryPath != "" {
			value["recovery_path"] = completion.result.RecoveryPath
		}
	}
	return value
}

func writeSetupRuntimeKnownFacts(stderr io.Writer, result nativeinstall.Result, err error) {
	var handoff interface {
		error
		HandoffCreated() bool
	}
	if errors.As(err, &handoff) {
		fmt.Fprintf(stderr, "Runtime handoff: created=%t\n", handoff.HandoffCreated())
	}
	var uncertain interface {
		error
		TargetWritesUncertain() bool
	}
	maybeWrites := errors.As(err, &uncertain) && uncertain.TargetWritesUncertain()
	if uncertain != nil {
		fmt.Fprintf(stderr, "Runtime write uncertainty: maybe-target-writes=%t\n", maybeWrites)
	}
	if result != (nativeinstall.Result{}) {
		fmt.Fprintf(stderr, "Known runtime result: status=%s; version=%s; release=%s; launcher=%s; host-integrations=%s\n", result.Status, result.Version, result.ReleaseID, result.Launcher, result.HostIntegrations)
	}
	var storeError *nativeinstall.StoreError
	storeOutcome := result.StoreOutcome
	if errors.As(err, &storeError) {
		storeOutcome = &storeError.Outcome
	}
	if storeOutcome != nil {
		out := (*storeOutcome)
		writes := fmt.Sprint(out.TargetWrites)
		if maybeWrites && !out.TargetWrites {
			writes = "unknown"
		}
		fmt.Fprintf(stderr, "Runtime release store: source-verified=%t; target-writes=%s; release-published=%t; published=%t; committed=%t; durable=%t; recovery-required=%t; phase=%s; recovery=%s\n", out.SourceVerified, writes, out.ReleasePublished, out.Published, out.Committed, out.Durable, out.RecoveryRequired, out.Phase, out.RecoveryPath)
	}
	var publication *safeio.PrivateRuntimeError
	if errors.As(err, &publication) {
		out := publication.Outcome
		fmt.Fprintf(stderr, "Runtime publication: published=%t; durable=%t; recovery-required=%t; recovery=%s\n", out.Published, out.Durable, out.RecoveryRequired, out.Stage)
	}
	var completion *machineUpgradeCompletionError
	if errors.As(err, &completion) {
		fmt.Fprintf(stderr, "Machine upgrade completion: committed=%t; durable=%t; recovery-required=true\n", completion.result.Committed, completion.result.Durable)
	}
}

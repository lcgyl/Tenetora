// Package app assembles the native CLI. Unsupported migration slices fail
// explicitly; they are never delegated to the old interpreter.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
)

type versionInfo struct {
	Product        string   `json:"product"`
	Version        string   `json:"version"`
	Commit         string   `json:"commit"`
	Engine         string   `json:"engine"`
	GOOS           string   `json:"os"`
	GOARCH         string   `json:"arch"`
	GoVersion      string   `json:"go_version"`
	ResourceSHA256 string   `json:"platform_contracts_sha256"`
	Platforms      []string `json:"platform_resource_names"`
}

func language(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "en", "en-us", "english":
		return "en", true
	case "zh", "zh-cn", "zh-hans", "chinese", "中文":
		return "zh", true
	default:
		return "", false
	}
}

func localized(lang, english, chinese string) string {
	if lang == "zh" {
		return chinese
	}
	return english
}

// Run returns process-style exit codes; only main calls os.Exit. JSON is
// reserved for requested machine output, while argument errors go to stderr.
func Run(arguments []string, stdout, stderr io.Writer) int {
	return RunContext(context.Background(), arguments, io.NopCloser(strings.NewReader("")), stdout, stderr)
}

type nativeCLIInvocation struct{}

// NativeCLIContext identifies a dispatch owned by a one-shot process entrypoint.
// It permits operation resource policy, not authentication or mutation authority.
// Embedded callers use RunContext directly without this marker.
func NativeCLIContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, nativeCLIInvocation{}, true)
}

// RunContext passes cancellation to subprocesses and owned input readers.
// Hook input is prepared for native cancellation before any blocking read;
// arbitrary inherited os.File.Close is not assumed to interrupt a raw read.
func RunContext(ctx context.Context, arguments []string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	ctx = environmentstatus.BeginSDKQueryCommand(ctx)
	ctx = withInvocationOccupationBudget(ctx)
	if handled, code := runNativeUninstallWorker(ctx, arguments, stdout, stderr); handled {
		return code
	}
	if handled, code := runNativeStoreWorker(ctx, arguments, stdout, stderr); handled {
		return code
	}
	if len(arguments) == 1 && arguments[0] == "__upgrade-preflight" {
		return runUpgradePreflightWorker(ctx, stdin, stdout, stderr)
	}
	if len(arguments) == 1 && arguments[0] == "__upgrade-apply" {
		return runUpgradeApplyWorker(ctx, stdin, stdout, stderr)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "CLI invocation was cancelled.")
		return 1
	}
	langRaw := os.Getenv("TENETORA_LANG")
	langExplicit := false
	args := make([]string, 0, len(arguments))
	for index := 0; index < len(arguments); index++ {
		value := arguments[index]
		if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
			fmt.Fprintln(stderr, "Invalid UTF-8 or NUL in arguments. / 参数包含无效 UTF-8 或空字符。")
			return 2
		}
		if value == "--" {
			args = append(args, arguments[index:]...)
			break
		}
		if len(args) > 0 && args[0] == "handoff" {
			if value == "--revoke" {
				// Handoff revoke is a boolean action; local-env revoke takes
				// an opaque value and remains handled by the generic list.
				args = append(args, value)
				continue
			}
			if handoffValueFlag(value) {
				args = append(args, value)
				if index+1 < len(arguments) {
					index++
					args = append(args, arguments[index])
				}
				continue
			}
		}
		// These values are opaque data, including text that resembles global
		// language flags. Never reinterpret an external payload as CLI control.
		if value == "--event" || value == "--dispatch-event" || value == "--dispatch-id" || value == "--child-id" || value == "--continuity-id" || value == "--session-id" || value == "-s" || value == "--acknowledge" || value == "--unacknowledge" || value == "--expires-days" || value == "--days" || value == "--investment-month" || value == "--investment-review" || value == "--investment-head" || value == "--samples" || value == "--hook-platform" || value == "--soft-budget-ms" || value == "--root" || value == "--max-depth" || value == "--max-candidates" || value == "--tool" || value == "--provider" || value == "--model" || value == "--home" || value == "--shell" || value == "--source-dir" || value == "--zip-file" || value == "--zip-url" || value == "--manifest-url" || value == "--mirror-url" || value == "--release-index-base" || value == "--release-descriptor-file" || value == "--channel" || value == "--sha256" || value == "--tools" || value == "-t" || value == "--mode" || value == "-m" || value == "--repository-scope" || value == "--gitignore" || value == "--migrate" || value == "--entrypoints" || value == "--defaults" || value == "--profile" || value == "--update-strategy" || value == "--kind" || value == "--summary" || value == "--impact-tool" || value == "--symbol" || value == "--affected-file" || value == "--reference-count" || value == "--baseline-command" || value == "--baseline-status" || value == "--baseline-reason" || value == "--rescan-command" || value == "--rescan-status" || value == "--verification-status" || value == "--expected-preflight-id" || value == "--reason" || value == "--allow" || value == "--revoke" || value == "--context" || value == "--message" || value == "--destination" || value == "--skill" || value == "--feature" || value == "--task" || value == "--name" || value == "--title" || value == "--depends-on" || value == "--deliverable" || value == "--acceptance" || value == "--timebox" || value == "--rationale" || value == "--contract-file" || value == "--criterion-check" || value == "--criterion-review" || value == "--criterion" || value == "--outcome" || value == "--evidence-level" || value == "--evidence-mode" || value == "--role" || value == "--reviewer-kind" || value == "--allow-path" || value == "--release-record" || value == "--artifact" || value == "--workflow-url" || value == "--artifact-url" || value == "--commit" || value == "--verified-at" || value == "--platform" || value == "--output" || value == "--child-proof" || value == "--producer" || value == "--changed-file" || value == "--gitlink-path" || value == "--gitlink" || value == "--module" || value == "--git-head" || value == "--claim-proof" || value == "--verification-evidence" || value == "--text" || value == "--file" || value == "--source" || value == "--verification-command" || value == "--expected-verification-command" || value == "--verification-arg" || value == "--scope" || value == "--verification-scope" || value == "--commit-message" || value == "--commit-message-file" || value == "--git-path" || value == "--git-index-file" || value == "--path" || value == "-p" || value == "--command" || value == "--owner-id" || value == "--admin-id" || value == "--admin-confirmation" || value == "--expected-revision" || value == "--ci-minimum" || value == "--timeout" {
			args = append(args, value)
			if index+1 < len(arguments) {
				index++
				args = append(args, arguments[index])
			}
			continue
		}
		if len(args) >= 2 && args[0] == "verify" && args[1] == "run" && !strings.HasPrefix(value, "-") {
			// Match flag.Parse/argparse.REMAINDER: child arguments after the
			// first command token are data, never global product controls.
			args = append(args, arguments[index:]...)
			break
		}
		if value == "--lang" {
			if index+1 == len(arguments) {
				fmt.Fprintln(stderr, "--lang requires en or zh. / --lang 需要 en 或 zh。")
				return 2
			}
			index++
			langRaw = arguments[index]
			langExplicit = true
		} else if strings.HasPrefix(value, "--lang=") {
			langRaw = strings.TrimPrefix(value, "--lang=")
			langExplicit = true
		} else {
			args = append(args, value)
		}
	}
	ctx, lang, ok := selectInvocationLanguage(ctx, langRaw, langExplicit)
	if !ok {
		fmt.Fprintln(stderr, "Unsupported language; use en or zh. / 不支持的语言；请使用 en 或 zh。")
		return 2
	}
	if len(args) == 0 {
		return runHome(ctx, lang, stdout, stderr)
	}
	if len(args) == 1 && args[0] == "--help" {
		text, err := nativeHelp(lang)
		if err != nil {
			return 1
		}
		_, err = io.WriteString(stdout, text)
		if err != nil {
			return 1
		}
		return 0
	}
	if len(args) == 1 && args[0] == "--version" {
		_, err := fmt.Fprintln(stdout, "tenetora "+buildinfo.Version)
		if err != nil {
			return 1
		}
		return 0
	}
	if args[0] == "benchmark" {
		return runBenchmark(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "insights" {
		return runInsights(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "installations" {
		return runInstallations(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "preflight" || args[0] == "install" || args[0] == "update" {
		return runInstallPlan(ctx, args[0], args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "upgrade" {
		return runUpgrade(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "cleanup" {
		return runCleanup(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "uninstall" {
		return runUninstall(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "setup-ci" {
		return runSetupCI(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "__release-contract" {
		return runReleaseContract(ctx, args[1:], stdout, stderr)
	}
	if args[0] == "checkpoint" {
		return runCheckpoint(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "rollback" {
		return runRollback(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "profile" {
		return runProfile(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "export" {
		return runExport(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "recap" {
		return runRecap(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "validate" {
		return runValidate(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "refresh" {
		return runRefresh(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "review" {
		return runReview(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "audit" {
		return runAudit(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "audit-configs" {
		return runAuditConfigs(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "observe" {
		return runObserve(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "completion" {
		return runShellCompletion(args[1:], stdout, stderr)
	}
	if args[0] == "diagnostics" {
		return runDiagnostics(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "doctor" {
		return runDoctor(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "status" {
		return runEnvironmentStatus(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "prompt-guard" {
		return runPromptGuard(ctx, args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "init" {
		return runInit(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "migrate" {
		return runMigrate(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "onboarding" {
		return runOnboarding(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "impact" {
		return runImpact(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "local-env" {
		return runLocalEnv(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "route" {
		return runRoute(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "skill-instructions" {
		return runSkillInstructions(args[1:], lang, stdout, stderr)
	}
	if args[0] == "capture-rule" {
		return runCaptureRule(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "rules" {
		return runRules(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "feature" {
		return runFeature(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "release-readiness" {
		return runReleaseReadiness(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "release-evidence" {
		return runReleaseEvidence(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "aggregate-claim" {
		return runAggregateClaim(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "cross-impact" {
		return runCrossImpact(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "repository-units" {
		return runRepositoryUnits(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "verification-plan" {
		return runVerificationPlan(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "verify" {
		return runVerify(ctx, args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "guard" {
		return runGuard(ctx, args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "run-all" {
		return runAll(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "state" {
		return runCurrentState(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "trail" {
		return runTrail(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "hook" {
		return runHook(ctx, args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "hooks" {
		return runHooks(ctx, args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "setup" {
		return runSetup(ctx, args[1:], lang, stdin, stdout, stderr)
	}
	if args[0] == "repair" {
		return runRepair(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "alignment" {
		return runAlignment(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "handoff" {
		return runHandoffTransfer(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "alignment-route" {
		return runAlignmentRoute(ctx, args[1:], stdout, stderr)
	}
	if args[0] == "loop-state" {
		return runLoop(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] == "delegation" {
		return runDelegation(ctx, args[1:], lang, stdout, stderr)
	}
	if args[0] != "version" {
		fmt.Fprintln(stderr, localized(lang, "Unknown or not yet implemented command.", "命令未知或尚未迁移。"))
		return 2
	}
	if len(args) > 2 || len(args) == 2 && args[1] != "--json" && args[1] != "--help" {
		fmt.Fprintln(stderr, localized(lang, "Invalid version arguments.", "version 参数无效。"))
		return 2
	}
	if len(args) == 2 && args[1] == "--help" {
		_, err := fmt.Fprintln(stdout, "tenetora version [--json]")
		if err != nil {
			return 1
		}
		return 0
	}
	digest, platforms, err := tenetora.PlatformResource()
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Embedded resource validation failed.", "内嵌资源校验失败。"))
		return 1
	}
	value := versionInfo{Product: "Tenetora", Version: buildinfo.Version, Commit: buildinfo.Commit,
		Engine: "go", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(),
		ResourceSHA256: digest, Platforms: platforms}
	if len(args) == 2 {
		err = json.NewEncoder(stdout).Encode(value)
	} else {
		_, err = fmt.Fprintf(stdout, "tenetora %s\nengine: go\ncommit: %s\nplatform: %s/%s\n",
			value.Version, value.Commit, value.GOOS, value.GOARCH)
	}
	if err != nil {
		return 1
	}
	return 0
}

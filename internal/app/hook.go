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
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/hook"
	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/runtimeobservation"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

func sessionStartDefaultsReminder(ctx context.Context, root, lang string) string {
	revision, _, err := tenetora.ProjectDefaultPack()
	if err != nil || revision < 1 {
		return ""
	}
	recorded, auditPending, pending := governance.PendingProjectDefaults(ctx, root, revision)
	if !pending {
		return ""
	}
	if auditPending {
		return localized(lang, "Project defaults are awaiting audit acceptance. Run `tenetora audit --strict --path .`, resolve findings, then rerun `tenetora review --confirm-defaults-reviewed --path .`.", "项目默认规则正在等待审计验收。请执行 `tenetora audit --strict --path .`，解决问题后再执行 `tenetora review --confirm-defaults-reviewed --path .`。")
	}
	message := localized(lang, "Project defaults need a model-owned review. Run `tenetora refresh --preview --path .`, then use `tenetora-update` to update `.tenetora` after reviewing the diff.", "项目默认规则需要由模型负责审查。请先执行 `tenetora refresh --preview --path .`，查看差异后再使用 `tenetora-update` 更新 `.tenetora`。")
	if recorded == nil {
		message += localized(lang, " The project defaults revision is unrecorded.", " 项目默认规则版本未记录。")
	}
	return message
}

func registerLegacyGovernance(ctx context.Context, root string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := governance.OpenProjectRoot(root)
	if err == nil {
		_, legacyErr := store.EntryKind(governance.Legacy)
		closeErr := store.Close()
		if closeErr != nil {
			return closeErr
		}
		if errors.Is(legacyErr, fs.ErrNotExist) {
			return ctx.Err()
		}
	}
	homes, err := installationHomes()
	if err != nil {
		return nil
	}
	classification, err := governance.Classify(ctx, root, homes.RegistryHome)
	if err != nil || classification.Status != "legacy-owned" {
		return err
	}
	_, err = installregistry.RegisterProject(ctx, installregistry.Options{Homes: homes}, installregistry.ProjectRegistration{
		Path:     root,
		Surfaces: map[string][]string{},
		Governance: &installregistry.Governance{
			State:             "legacy-owned",
			Layout:            ".harness",
			Classification:    classification.Status,
			SourceFingerprint: classification.SourceFingerprint,
		},
	}, time.Now().UTC())
	return err
}

func runHook(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer) (exit int) {
	return runHookWithTiming(ctx, args, lang, stdin, stdout, stderr, 1000, executingObservationSource)
}

func runHookWithTiming(ctx context.Context, args []string, lang string, stdin io.ReadCloser, stdout, stderr io.Writer, softBudgetMS float64, timingSource func(string) (runtimeobservation.Source, error)) (exit int) {
	if len(args) == 1 && args[0] == "--help" {
		if _, err := fmt.Fprintln(stdout, "tenetora hook session-start|user-prompt-submit|pre-tool-commit|subagent-start|subagent-stop|stop --platform codex|claude --path <project>\ntenetora hook pre-tool-external-input|post-tool-external-input --platform claude --path <project>\ntenetora hook session-start|pre-tool-commit|stop --platform cursor [--path <workspace>]\ntenetora hook session-start|user-prompt-submit|pre-tool-commit --platform pi --path <project>\nMaterialized Claude SDK resources add --sdk-input.\ntenetora hook --runtime-check"); err != nil {
			return 1
		}
		return 0
	}
	if len(args) == 1 && args[0] == "--runtime-check" {
		_, platforms, err := tenetora.PlatformResource()
		if err != nil {
			fmt.Fprintln(stderr, "Hook runtime resources are invalid.")
			return 1
		}
		if _, err := fmt.Fprintf(stdout, "tenetora-hook-runtime go %s contract=ok platforms=%s\n", runtime.Version(), strings.Join(platforms, ",")); err != nil {
			return 1
		}
		return 0
	}
	if len(args) == 0 || !hook.SupportedMode(args[0]) {
		fmt.Fprintln(stderr, "tenetora hook session-start|user-prompt-submit|stop --platform codex|claude [--path <project>]; pre-tool-external-input|post-tool-external-input --platform claude")
		return 2
	}
	flags := flag.NewFlagSet("tenetora hook "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("path", ".", "Explicit project root / 明确的项目根")
	platform := flags.String("platform", "", "Explicit host platform / 明确的宿主")
	sdkInput := flags.Bool("sdk-input", false, "Canonical native SDK input / 原生SDK标准输入")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected Hook argument.")
		return 2
	}
	explicitRoot := false
	flags.Visit(func(selected *flag.Flag) {
		if selected.Name == "path" {
			explicitRoot = true
		}
	})
	defer func() {
		mapped := nativeHookExit(args[0], *platform, exit)
		if mapped != exit {
			// Native SDKs treat ordinary exit1 as a nonblocking failure.
			// PreToolUse exit2 plus a fixed reason blocks the tool.
			fmt.Fprintln(stderr, localized(lang, "Tenetora could not complete the selected pre-tool check. Do not run the operation until the input and project boundary can be verified.", "Tenetora 未能完成所选工具调用前检查；确认输入与项目边界前，请勿执行该操作。"))
		}
		exit = mapped
	}()
	raw, err := readOwnedInput(ctx, stdin, strictjson.MaxBytes)
	if err != nil || len(raw) > strictjson.MaxBytes || ctx.Err() != nil {
		fmt.Fprintln(stderr, "Hook input is unavailable or exceeds limit.")
		return 1
	}
	environment := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			environment[key] = value
		}
	}
	started := time.Now()
	selectedRoot, rootErr := expandSelectedDirectory(*root)
	if rootErr != nil {
		fmt.Fprintln(stderr, "Hook project path is unavailable.")
		return 1
	}
	if *platform == "cursor" {
		selectedRoot, rootErr = cursorHookProject(ctx, args[0], raw, selectedRoot, explicitRoot)
		if rootErr != nil {
			fmt.Fprintln(stderr, "Cursor callback workspace selection is unavailable or ambiguous.")
			return 1
		}
	}
	userHomeForCache, cacheHomeErr := os.UserHomeDir()
	if cacheHomeErr != nil && environment["TENETORA_HOOK_CACHE_DIR"] != "" {
		fmt.Fprintln(stderr, "Hook cache home is unavailable.")
		return 1
	}
	cacheDirectory, cacheErr := observationDirectory(environment["TENETORA_HOOK_CACHE_DIR"], userHomeForCache)
	if cacheErr != nil {
		fmt.Fprintln(stderr, "Hook cache override is invalid.")
		return 1
	}
	prepared, err := hook.Prepare(ctx, args[0], raw, hook.Options{Root: selectedRoot, Platform: *platform, Language: lang, Environment: environment, Now: started.UTC(), CacheDirectory: cacheDirectory, SDKInput: *sdkInput})
	defer func() { hook.ClosePrepared(prepared) }()
	defer func() {
		recordNativeHookTiming(ctx, prepared, environment, started, nativeHookExit(args[0], *platform, exit), lang, stderr, softBudgetMS, timingSource)
	}()
	value := prepared.Response
	if err != nil {
		if *platform == "cursor" || *platform == "pi" || *platform == "opencode" {
			fmt.Fprintln(stderr, "Native callback input or project boundary is unavailable.")
		} else if *platform == "codex" && (args[0] == "subagent-start" || args[0] == "subagent-stop") {
			fmt.Fprintln(stderr, "Native Codex callback input or project boundary is unavailable.")
		} else if (*platform == "claude" || *platform == "zcode") && (args[0] == "subagent-start" || args[0] == "subagent-stop" || args[0] == "pre-tool-external-input" || args[0] == "post-tool-external-input") {
			fmt.Fprintln(stderr, "Native callback input or project boundary is unavailable.")
		} else if args[0] == "pre-tool-commit" {
			fmt.Fprintln(stderr, "PreToolUse input or project boundary is unavailable.")
		} else {
			fmt.Fprintln(stderr, err.Error())
		}
		reportSubagentObservation(prepared, lang, stderr)
		return 1
	}
	if prepared.Subagent != nil && prepared.Subagent.Status == "error" {
		fmt.Fprintln(stderr, localized(lang, "Reported subagent lifecycle observation is unconfirmed.", "Subagent 生命周期观察状态无法确认。"))
		reportSubagentObservation(prepared, lang, stderr)
	}
	var managedCommitHooks *githooks.Binding
	var managedCommitContext context.Context
	if request, required := hook.PrecommitManagedHookRequest(prepared); required {
		var cancel context.CancelFunc
		managedCommitContext, cancel = context.WithDeadline(ctx, request.Deadline)
		defer cancel()
		if homes, homeErr := installationHomes(); homeErr == nil {
			binding, status, bindErr := githooks.BindStatus(managedCommitContext, githooks.Options{Root: request.Root, Homes: homes, Environment: environment, Now: started.UTC()})
			if binding != nil {
				defer binding.Close()
			}
			if bindErr == nil && status.Installed && binding != nil && binding.Validate(managedCommitContext) == nil {
				managedCommitHooks = binding
			}
		}
		if ctx.Err() != nil {
			return 1
		}
		prepared = hook.ResolvePrecommitManagedHooks(prepared, managedCommitHooks != nil)
	}
	home, homeErr := governanceHome()
	userHome, userErr := os.UserHomeDir()
	var onboardingPreview governance.OnboardingObservation
	onboardingText := ""
	if args[0] == "session-start" && homeErr == nil && userErr == nil {
		preview, observeErr := governance.PeekOnboarding(ctx, home, prepared.Root, *platform, userHome, time.Now())
		onboardingPreview = preview
		if ctx.Err() != nil {
			return 1
		}
		if observeErr != nil {
			fmt.Fprintln(stderr, localized(lang, "Onboarding preference observation was unavailable; existing Hook context retained.", "Onboarding偏好暂时无法读取，已有Hook上下文已保留。"))
		} else if preview.ShouldRemind {
			onboardingText = onboardingReminderText(preview, lang)
			prepared = hook.AppendContext(prepared, onboardingText, lang)
			value = prepared.Response
		}
	}
	if args[0] == "session-start" {
		if reminder := sessionStartDefaultsReminder(ctx, prepared.Root, lang); reminder != "" {
			prepared = hook.AppendContext(prepared, reminder, lang)
			value = prepared.Response
		}
		if prepared.Governed && (*platform == "claude" || *platform == "zcode") {
			if homes, err := installationHomes(); err == nil {
				prepared = hook.AppendContext(prepared, staleSessionSkill(prepared.Root, *platform, lang, environment, homes), lang)
			}
		}
	}
	if managedCommitHooks != nil && managedCommitHooks.Validate(managedCommitContext) != nil {
		prepared = hook.ResolvePrecommitManagedHooks(prepared, false)
	}
	if args[0] == "pre-tool-commit" {
		prepared, err = hook.FinalizePrecommit(ctx, prepared, lang)
		if err != nil {
			fmt.Fprintln(stderr, "PreToolUse input or project boundary changed before emission.")
			return 1
		}
	}
	value = prepared.Response
	if err := hook.CheckPrepared(ctx, prepared); err != nil {
		fmt.Fprintln(stderr, "Hook context source changed before emission.")
		reportSubagentObservation(prepared, lang, stderr)
		return 1
	}
	if managedCommitHooks != nil && managedCommitHooks.Validate(managedCommitContext) != nil {
		prepared = hook.ResolvePrecommitManagedHooks(prepared, false)
		value = prepared.Response
	}
	var cursorValue map[string]any
	if *platform == "codex" {
		var protocolErr error
		value, protocolErr = hook.CodexResponse(args[0], value)
		if protocolErr != nil {
			fmt.Fprintln(stderr, "Codex Hook output could not be represented by its native event protocol.")
			reportSubagentObservation(prepared, lang, stderr)
			return 1
		}
	} else if *platform == "claude" {
		var protocolErr error
		value, protocolErr = hook.ClaudeResponse(args[0], value)
		if protocolErr != nil {
			fmt.Fprintln(stderr, "Claude Hook output could not be represented by its native event protocol.")
			reportSubagentObservation(prepared, lang, stderr)
			return 1
		}
	} else if *platform == "pi" {
		var protocolErr error
		value, protocolErr = hook.PiResponse(args[0], value)
		if protocolErr != nil {
			fmt.Fprintln(stderr, "Pi Hook output could not be represented by its native adapter protocol.")
			return 1
		}
	} else if *platform == "opencode" {
		var protocolErr error
		value, protocolErr = hook.OpenCodeResponse(args[0], value)
		if protocolErr != nil {
			fmt.Fprintln(stderr, "OpenCode Hook output could not be represented by its native adapter protocol.")
			return 1
		}
	} else if *platform == "zcode" {
		var protocolErr error
		value, protocolErr = hook.ZCodeResponse(args[0], value)
		if protocolErr != nil {
			fmt.Fprintln(stderr, "ZCode Hook output could not be represented by its native event protocol.")
			reportSubagentObservation(prepared, lang, stderr)
			return 1
		}
	} else if *platform == "cursor" {
		var protocolErr error
		cursorValue, protocolErr = hook.CursorResponse(args[0], value)
		if protocolErr != nil {
			fmt.Fprintln(stderr, "Cursor Hook output could not be represented by its native event protocol.")
			return 1
		}
	}
	if !prepared.Silent || *platform == "cursor" {
		var payload any = value
		if *platform == "cursor" {
			payload = cursorValue
		}
		if err := json.NewEncoder(stdout).Encode(payload); err != nil {
			reportSubagentObservation(prepared, lang, stderr)
			return 1
		}
	}
	if ctx.Err() != nil {
		reportSubagentObservation(prepared, lang, stderr)
		return 1
	}
	if args[0] == "session-start" {
		if registerErr := registerLegacyGovernance(ctx, prepared.Root); registerErr != nil {
			fmt.Fprintln(stderr, localized(lang, "Hook output was emitted; legacy governance registration is unconfirmed.", "Hook 上下文已输出，但旧治理登记状态无法确认。"))
		}
	}
	managedCommitBindingChanged := false
	if managedCommitHooks != nil && managedCommitHooks.Validate(managedCommitContext) != nil {
		managedCommitBindingChanged = true
		fmt.Fprintln(stderr, localized(lang, "Hook advisory was emitted; the managed Git Hook binding changed. Rerun the check before committing.", "Hook 提示已输出，但受管 Git Hook 绑定已变化；提交前请重新检查。"))
	}
	if prepared.ExternalStatus != "" && prepared.Governed {
		if _, err := hook.RecordExternalEmission(ctx, prepared); err != nil {
			fmt.Fprintln(stderr, localized(lang, "Hook result was emitted; guard activity recording is unconfirmed.", "Hook 结果已输出；guard activity 记录状态无法确认。"))
		}
	}
	if args[0] == "pre-tool-commit" && prepared.Governed {
		if err := hook.RecordPrecommitEmission(ctx, prepared); err != nil {
			fmt.Fprintln(stderr, localized(lang, "Hook result was emitted; commit guard activity is unconfirmed.", "Hook 结果已输出；提交门禁活动记录状态无法确认。"))
		}
	}
	if args[0] == "session-start" && homeErr == nil && userErr == nil {
		var persistenceErr error
		if onboardingText != "" && value.Specific != nil && strings.Contains(value.Specific.AdditionalContext, onboardingText) {
			_, persistenceErr = governance.ObserveOnboardingShown(ctx, home, prepared.Root, *platform, userHome, onboardingPreview.Classification, time.Now())
		} else {
			_, persistenceErr = governance.RefreshOnboarding(ctx, home, prepared.Root, *platform, userHome, time.Now())
		}
		if persistenceErr != nil {
			fmt.Fprintln(stderr, localized(lang, "Hook output was emitted; onboarding persistence is unconfirmed.", "Hook 上下文已输出，onboarding 保存状态无法确认。"))
		}
	}
	if value.Specific != nil {
		prepared.EmittedChars = utf8.RuneCountInString(value.Specific.AdditionalContext)
	}
	if err := hook.FinalizeEmission(ctx, prepared, time.Now().UTC()); err != nil {
		fmt.Fprintln(stderr, localized(lang, "Hook context was emitted; cache persistence is unconfirmed.", "Hook 上下文已输出，缓存保存状态无法确认。"))
	}
	if args[0] == "stop" {
		if err := hook.FinalizeStopReminder(ctx, prepared, time.Now().UTC()); err != nil {
			fmt.Fprintln(stderr, localized(lang, "Hook output was emitted; ordinary Stop reminder persistence is unconfirmed.", "Hook 输出已发送，但普通 Stop 提示保存状态无法确认。"))
		}
	}
	if prepared.Governed {
		store, openErr := safeio.Open(prepared.Root)
		if openErr == nil {
			defer store.Close()
			observationSource := hookObservationSource(args[0], *platform)
			recordRuntime := func() error {
				actualSource, sourceErr := observationSource()
				if sourceErr != nil || homeErr != nil {
					return nil
				}
				directory, directoryErr := observationDirectory(environment["TENETORA_OBSERVATION_DIR"], userHome)
				if directoryErr != nil {
					return nil
				}
				actualSource.Kind = "native-hook"
				input := runtimeobservation.Input{Platform: *platform, Event: args[0], SessionID: prepared.Identity.SessionID, OwnerID: prepared.Identity.OwnerID, ContinuityID: prepared.Identity.ContinuityID, Source: actualSource}
				if prepared.Subagent != nil && prepared.Subagent.DispatchID != "" && prepared.Subagent.DispatchEvent != "" {
					input.DispatchID = prepared.Subagent.DispatchID
					input.DispatchEvent = prepared.Subagent.DispatchEvent
				}
				_, err := runtimeobservation.Record(ctx, runtimeobservation.Options{Home: home, Directory: directory, Root: prepared.Root}, input)
				return err
			}
			var runtimeResult chan error
			if prepared.Mode == "session-start" {
				// The two post-emission records have independent producers. Keep
				// their original fences and join both before closing this request.
				runtimeResult = make(chan error, 1)
				go func() { runtimeResult <- recordRuntime() }()
			}
			// External guards and subagents retain their own activity contracts.
			// Route/cache context and commit advisories carry bounded context facts.
			recordsContext := prepared.Mode == "session-start" || prepared.Mode == "user-prompt-submit" || prepared.Mode == "pre-tool-commit"
			if recordsContext && value.Specific != nil && prepared.FullChars > 0 && !managedCommitBindingChanged {
				full := int64(prepared.FullChars)
				emitted := int64(prepared.EmittedChars)
				// Onboarding may append actual emitted context after the core's text.
				if prepared.Mode == "session-start" && emitted > full {
					full = emitted
				}
				var recordErr error
				if prepared.Mode == "pre-tool-commit" {
					recordErr = hook.RecordPrecommitContextEmission(ctx, prepared)
				} else {
					_, recordErr = observation.Record(ctx, store, observation.Event{Type: "context-injection", Source: observation.Source{Kind: "context-emission", SHA256: prepared.SourceSHA256}, QueryFinalized: true, Context: &observation.Context{Mode: prepared.ContextMode, FullChars: full, EmittedChars: emitted, EstimatedCharsSaved: max(int64(0), full-emitted), EstimateBasis: "heuristic_chars_div_4", BudgetChars: int64(prepared.BudgetChars), EstimatedTokens: float64(emitted) / 4, TokenEstimateBasis: "heuristic_chars_div_4", Truncated: prepared.Truncated, Degraded: prepared.Degraded, HighPriorityOverflow: prepared.HighPriorityOverflow}})
				}
				if recordErr != nil {
					fmt.Fprintln(stderr, localized(lang, "Hook context was emitted; activity recording is unconfirmed.", "Hook 上下文已输出，活动记录状态无法确认。"))
				}
			}
			var observeErr error
			if runtimeResult != nil {
				observeErr = <-runtimeResult
			} else {
				observeErr = recordRuntime()
			}
			if observeErr != nil {
				fmt.Fprintln(stderr, localized(lang, "Hook runtime observation is unconfirmed; handler output retained.", "Hook 运行时观测状态无法确认；处理输出已保留。"))
			}
		}
	}
	return 0
}

func nativeHookExit(mode, platform string, code int) int {
	if code != 0 && (platform == "codex" && mode == "pre-tool-commit" || (platform == "claude" || platform == "zcode") && (mode == "pre-tool-commit" || mode == "pre-tool-external-input")) {
		return 2
	}
	return code
}

func reportSubagentObservation(prepared hook.Prepared, lang string, stderr io.Writer) {
	if prepared.Subagent == nil {
		return
	}
	value := prepared.Subagent
	fmt.Fprintf(stderr, "%s: state=%s; revision=%d; own-commit-known=%t; own-committed=%t\n", localized(lang, "Subagent observation", "Subagent 观察"), value.Status, value.Revision, value.OwnCommitKnown, value.OwnCommitted)
}

func recordNativeHookTiming(ctx context.Context, prepared hook.Prepared, environment map[string]string, started time.Time, exit int, lang string, stderr io.Writer, softBudgetMS float64, timingSource func(string) (runtimeobservation.Source, error)) {
	if !prepared.Governed || environment["TENETORA_HOOK_TIMING"] != "on" || ctx.Err() != nil {
		return
	}
	finished := time.Now()
	source, sourceErr := timingSource(prepared.Platform)
	var hashes map[string]string
	unchanged := false
	if sourceErr == nil {
		hashes = map[string]string{"handler": source.Fingerprint}
		unchanged = hook.CheckPrepared(ctx, prepared) == nil
	}
	store, err := safeio.Open(prepared.Root)
	if err != nil {
		return
	}
	defer store.Close()
	_, err = hookmetrics.Record(ctx, store, hookmetrics.Sample{Timestamp: finished.UTC(), Platform: prepared.Platform, Mode: prepared.Mode, Origin: "native-host", CacheState: prepared.CacheState, Boundary: "native-handler-wall-time", DurationMS: float64(finished.Sub(started).Nanoseconds()) / 1e6, ReturnCode: exit, SoftBudgetMS: softBudgetMS, SourceSHA256: hashes, SourceUnchanged: unchanged})
	if err != nil {
		fmt.Fprintln(stderr, localized(lang, "Hook timing persistence is unconfirmed; actual handler result retained.", "Hook 耗时记录状态无法确认；实际处理结果已保留。"))
	}
}

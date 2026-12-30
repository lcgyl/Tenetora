// Package hook implements bounded native host callbacks. Hook context and
// ordinary observations never activate a host or certify task completion.
package hook

import (
	"context"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/hostcontext"
	"github.com/lcgyl/tenetora/internal/project"
	"github.com/lcgyl/tenetora/internal/rules"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/taskroute"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

type SpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	AdditionalContext        string `json:"additionalContext,omitempty"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}
type Response struct {
	Specific      *SpecificOutput `json:"hookSpecificOutput,omitempty"`
	Decision      string          `json:"decision,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	SystemMessage string          `json:"systemMessage,omitempty"`
	NonBlocking   bool            `json:"-"`
}
type Options struct {
	Root, Platform, Language string
	CacheDirectory           string
	Environment              map[string]string
	Now                      time.Time
	// Materialized native plugins select their SDK frame explicitly; ordinary
	// CLI callers retain their existing input extensions.
	SDKInput bool
}
type Prepared struct {
	Response                                                  Response
	Root, Platform, Mode, EventName, CacheState, SourceSHA256 string
	Identity                                                  hostcontext.Context
	FullChars                                                 int
	EmittedChars                                              int
	BudgetChars                                               int
	HighPriorityOverflow                                      bool
	ContextMode                                               string
	Truncated, Degraded, Governed, CacheEligible              bool
	Silent, ExternalEvaluated                                 bool
	ExternalStatus                                            string
	Subagent                                                  *SubagentOutput
	cacheOverride, cachePrefix                                string
	commands                                                  []string
	FullContext                                               string
	contexts                                                  []string
	rulesFingerprint, sessionHash                             string
	stopReminderKey                                           string
	stopReminderEligible, stopReminderSuppressed              bool
	alignment                                                 alignmentFence
	precommit                                                 *precommitState
	observedAt                                                time.Time
	rootInfo, governanceInfo                                  fs.FileInfo
}

func text(lang, en, zh string) string {
	if lang == "zh" {
		return zh
	}
	return en
}
func actor(identity hostcontext.Context) alignment.Identity {
	return alignment.Identity{OwnerID: identity.OwnerID, HostSessionID: identity.SessionID, ConversationID: identity.ConversationID, ContinuityID: identity.ContinuityID, Tool: identity.Tool}
}
func eventName(mode string) string {
	switch mode {
	case "session-start":
		return "SessionStart"
	case "user-prompt-submit":
		return "UserPromptSubmit"
	case "stop":
		return "Stop"
	case "pre-tool-external-input", "pre-tool-commit":
		return "PreToolUse"
	case "post-tool-external-input":
		return "PostToolUse"
	case "subagent-start":
		return "SubagentStart"
	case "subagent-stop":
		return "SubagentStop"
	}
	return ""
}

var acknowledgements = lazypattern.New(`(?i)^\s*(谢谢|多谢|好的|好|收到|明白|ok|okay|嗯|嗯嗯|done|thanks|thank you)[。.!！\s]*$`)

func continuation(prompt string) bool {
	s := strings.TrimSpace(strings.ToLower(prompt))
	for _, prefix := range []string{"continue", "resume", "next step"} {
		if s == prefix || strings.HasPrefix(s, prefix+" ") || strings.HasPrefix(s, prefix+"\n") {
			return true
		}
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "请"))
	for _, prefix := range []string{"继续", "下一步", "接着来", "往下走", "恢复执行", "恢复任务", "恢复进度", "恢复循环", "恢复上次"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return s == "恢复"
}
func identityContext(identity hostcontext.Context, lang string) string {
	if !identity.IdentityPresent {
		return ""
	}
	return text(lang, fmt.Sprintf("Host session: %s; owner: %s; continuity: %s. These are not task alignment IDs or user goal confirmation.", identity.SessionID, identity.OwnerID, identity.ContinuityID), fmt.Sprintf("宿主会话：%s；owner：%s；连续性：%s。它们不是任务 alignment ID，也不代表用户已确认目标。", identity.SessionID, identity.OwnerID, identity.ContinuityID))
}

func rulesFingerprint(payload rules.Payload) string {
	type item struct {
		Path    string
		Exists  bool
		Content string
	}
	items := []item{}
	for _, file := range payload.Files {
		content := ""
		if file.Content != nil {
			content = *file.Content
		}
		items = append(items, item{file.Path, file.Exists, content})
	}
	return observation.HashValue(items)
}
func routeText(route taskroute.Result, payload rules.Payload, lang string) string {
	headings := []string{text(lang, "# Tenetora route", "# Tenetora 路由"), text(lang, "Recommended contexts: ", "建议上下文：") + strings.Join(route.Contexts, ", "), text(lang, "Required guard commands:", "必须执行的 guard 命令：")}
	for _, command := range route.Commands {
		headings = append(headings, "- "+command)
	}
	headings = append(headings, text(lang, "Loaded rule files (bounded excerpts; reload complete rules before omitted details):", "已加载规则文件（有界摘录；执行被省略细节前重新加载完整规则）："))
	for _, file := range payload.Files {
		if !file.Exists || file.Content == nil {
			continue
		}
		content := strings.TrimSpace(*file.Content)
		runes := []rune(content)
		if len(runes) > 1200 {
			content = string(runes[:1200]) + text(lang, "\n[Rule excerpt shortened; reload this complete rule before acting.]", "\n[规则摘录已缩短；执行前请重新加载完整规则。]")
		}
		headings = append(headings, "## "+file.Path+"\n"+content)
	}
	if len(payload.Missing) > 0 {
		headings = append(headings, text(lang, "Missing rule files: ", "缺失规则文件：")+strings.Join(payload.Missing, ", "))
	}
	if route.Alignment.Recommendation != "" {
		headings = append(headings, fmt.Sprintf("Alignment: %s; risk=%s; %s", route.Alignment.Recommendation, route.Alignment.RiskLevel, strings.Join(route.Alignment.Reasons, "; ")))
	}
	return strings.Join(headings, "\n\n")
}
func Prepare(ctx context.Context, mode string, raw []byte, options Options) (Prepared, error) {
	p := Prepared{Mode: mode, Platform: options.Platform, ContextMode: "full", CacheState: "unknown", EventName: eventName(mode)}
	p.Silent = externalInputMode(mode) || subagentMode(mode) || mode == "pre-tool-commit"
	if !SupportsPlatformMode(mode, options.Platform) {
		return p, errors.New("unsupported native Hook mode or platform")
	}
	if err := ctx.Err(); err != nil {
		return p, err
	}
	if options.Now.IsZero() {
		options.Now = time.Now().UTC()
	}
	var event map[string]any
	if err := strictjson.Decode(raw, &event); err != nil || event == nil {
		return p, errors.New("Hook input must be a bounded valid JSON object")
	}
	if options.SDKInput {
		var adaptErr error
		switch options.Platform {
		case "claude":
			event, adaptErr = AdaptClaudeEvent(mode, event)
		case "zcode":
			event, adaptErr = AdaptZCodeEvent(mode, event)
		default:
			return p, errors.New("explicit native SDK input is unsupported for this platform")
		}
		if adaptErr != nil {
			return p, adaptErr
		}
	} else if options.Platform == "cursor" {
		var adaptErr error
		event, adaptErr = AdaptCursorEvent(mode, event)
		if adaptErr != nil {
			return p, adaptErr
		}
	} else if options.Platform == "pi" {
		var adaptErr error
		event, adaptErr = AdaptPiEvent(mode, event)
		if adaptErr != nil {
			return p, adaptErr
		}
	} else if options.Platform == "opencode" {
		var adaptErr error
		event, adaptErr = AdaptOpenCodeEvent(mode, event)
		if adaptErr != nil {
			return p, adaptErr
		}
	} else if options.Platform == "codex" && (mode == "pre-tool-commit" || subagentMode(mode)) {
		// The new native Codex callbacks use the actual SDK frame. The three
		// older entries retain their existing explicit Tenetora extensions.
		var adaptErr error
		event, adaptErr = AdaptCodexEvent(mode, event)
		if adaptErr != nil {
			return p, adaptErr
		}
	}
	if mode == "pre-tool-commit" {
		event = precommitNormalizeEvent(event)
	}
	for _, key := range []string{"hook_event_name", "hookEventName"} {
		if value, present := event[key]; present && value != p.EventName {
			return p, errors.New("Hook event name does not match selected mode")
		}
	}
	store, err := safeio.Open(options.Root)
	if err != nil {
		return p, err
	}
	defer store.Close()
	p.Root = store.Path()
	workingDirectory := p.Root
	if cwd, present := event["cwd"]; present {
		value, ok := cwd.(string)
		if !ok || value == "" {
			return p, errors.New("Hook cwd must be a project directory")
		}
		if !filepath.IsAbs(value) {
			if mode == "pre-tool-commit" {
				value = p.Root + string(filepath.Separator) + value
			} else {
				value = filepath.Join(p.Root, value)
			}
		}
		selected, e := safeio.Open(value)
		if e != nil {
			return p, e
		}
		workingDirectory = selected.Path()
		selected.Close()
		if !precommitWithin(p.Root, workingDirectory) {
			return p, errors.New("Hook cwd belongs to another project")
		}
	}
	if mode == "session-start" && options.Platform == "claude" {
		root := claudeSessionWorktree(ctx, workingDirectory)
		if root != "" && precommitWithin(root, p.Root) &&
			!precommitWithin(p.Root, root) {
			// Keep an explicitly selected governance boundary inside the worktree.
			if _, err := store.EntryKind(".tenetora"); !errors.Is(err, fs.ErrNotExist) {
				root = p.Root
			}
		}
		if root != "" && root != p.Root {
			selected, err := safeio.Open(root)
			if err != nil {
				return p, err
			}
			defer selected.Close()
			store, p.Root = selected, selected.Path()
		}
	}
	p.cacheOverride = options.CacheDirectory
	p.cachePrefix = CacheDirectory
	if p.cacheOverride != "" {
		p.cachePrefix = "go-v1/" + store.Fingerprint()
	}
	p.rootInfo, err = store.RootInfo()
	if err != nil {
		return p, err
	}
	if mode == "pre-tool-commit" {
		selected, selection, present, err := selectPrecommitStore(ctx, store, event, options.Environment)
		p.precommit = &precommitState{selection: selection}
		if err != nil || !present {
			return p, err
		}
		if selected != store {
			defer selected.Close()
			store = selected
			p.Root = selected.Path()
			p.rootInfo, err = selected.RootInfo()
			if err != nil {
				return p, err
			}
		}
	}
	if externalInputMode(mode) || subagentMode(mode) || mode == "pre-tool-commit" {
		machine, err := machineGovernance(ctx, store, options.Environment)
		if err != nil {
			return p, err
		}
		if machine {
			return p, nil
		}
	}
	kind, err := store.EntryKind(".tenetora")
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil || !kind.IsDir() {
		return p, errors.New("Hook governance directory is unsafe")
	}
	directory, err := store.OpenDirectory(".tenetora")
	if err != nil {
		return p, err
	}
	p.governanceInfo, err = directory.Stat(".")
	directory.Close()
	if err != nil {
		return p, err
	}
	p.Governed = true
	p.observedAt = options.Now
	p.Identity = hostcontext.Extract(event, p.Platform, options.Environment, options.Now)
	p.sessionHash = observation.Hash([]byte(p.Identity.SessionID))
	if p.Identity.SessionID == "" {
		p.sessionHash = ""
	}
	if mode == "pre-tool-commit" {
		return preparePrecommit(ctx, p, event, options, store)
	}
	if subagentMode(mode) {
		fence := func() error { return checkPreparedStore(ctx, p, store) }
		if err := fence(); err != nil {
			return p, err
		}
		lifecycle, err := PrepareSubagent(ctx, mode, event, options, p.Identity, store, fence)
		p.Subagent = &lifecycle
		p.Response, p.Silent = lifecycle.Response, !lifecycle.Emit
		p.SourceSHA256 = observation.HashValue(struct {
			Event, Status string
			Revision      uint64
			Response      Response
		}{p.EventName, lifecycle.Status, lifecycle.Revision, lifecycle.Response})
		if p.Response.Specific != nil {
			p.FullChars = utf8.RuneCountInString(p.Response.Specific.AdditionalContext)
			p.EmittedChars = p.FullChars
		}
		return p, err
	}
	if externalInputMode(mode) {
		prepared, err := PrepareExternalInput(ctx, mode, event, options.Platform, options.Language)
		if err != nil {
			return p, err
		}
		p.Response, p.Silent = prepared.Response, !prepared.Emit
		p.ExternalEvaluated, p.ExternalStatus = prepared.Evaluated, prepared.Status
		// This binds safe emitted/finalized metadata, never raw fetched content.
		p.SourceSHA256 = observation.HashValue(struct {
			Event, Status string
			Evaluated     bool
			Response      Response
		}{p.EventName, p.ExternalStatus, p.ExternalEvaluated, p.Response})
		if p.Response.Specific != nil {
			p.FullChars = utf8.RuneCountInString(p.Response.Specific.AdditionalContext)
			p.EmittedChars = p.FullChars
		}
		return p, CheckPrepared(ctx, p)
	}
	status, err := project.Inspect(p.Root)
	if err != nil {
		// SessionStart is an informational handoff. A malformed authored
		// manifest must remain visible as unrecorded governance, while the
		// callback still gives the model the recovery path. Other modes keep
		// the fail-closed project status contract.
		if mode != "session-start" || !strings.Contains(err.Error(), "governance manifest is invalid") {
			return p, err
		}
		status = project.Status{Governance: "needs-review", ExecutionState: "unverified", HistoryStatus: "unknown", Diagnostics: []string{"governance-manifest-invalid-unrecorded"}}
	}
	identity := identityContext(p.Identity, options.Language)
	if mode == "stop" {
		p.Response, err = stopResponse(ctx, p.Root, event, options, p.Identity)
		if err == nil && p.Response.SystemMessage != "" && p.Response.Decision == "" {
			p.stopReminderKey = stopReminderHash(p)
			if p.stopReminderKey != "" {
				p.stopReminderEligible = true
				shown, readErr := stopReminderShown(ctx, p, options.Now)
				if readErr == nil && shown {
					p.Response = Response{}
					p.stopReminderSuppressed = true
				}
			}
		}
		p.SourceSHA256 = observation.HashValue(p.Response)
		return p, err
	}
	var full string
	if mode == "session-start" {
		full = text(options.Language, fmt.Sprintf("Tenetora runtime governance is active for this project.\n- Runtime version: %s; execution state: %s.\n- Use the managed tenetora CLI for governance actions.\n- Load task-specific route/rules; run the matching guard before commit, external input, rule changes or completion claims.\n- Do not borrow another host's skill directory or persist a local CLI fallback. Ordinary stops are informational; completion proof is required only when declaring completion.", buildinfo.Version, status.ExecutionState), fmt.Sprintf("Tenetora 项目治理已启用。\n- 运行时版本：%s；执行状态：%s。\n- 治理操作使用受管 tenetora CLI。\n- 任务开始时加载对应 route/rules；提交、外部输入、规则变更或完成声明前执行匹配 guard。\n- 不要使用其他宿主的 skill 目录，也不要持久化本地 CLI fallback。普通停止仅作提示，只有声明完成时才需要完成凭证。", buildinfo.Version, status.ExecutionState))
		if feedback := recentGovernanceFeedback(ctx, store, options.Language, options.Now); feedback != "" {
			full = feedback + "\n\n" + full
		}
	} else {
		prompt, present := event["prompt"]
		if !present {
			return p, errors.New("UserPromptSubmit requires a string prompt")
		}
		value, ok := prompt.(string)
		if !ok || !utf8.ValidString(value) {
			return p, errors.New("UserPromptSubmit requires a valid string prompt")
		}
		value = strings.TrimSpace(value)
		active, fence, err := alignmentContext(ctx, store, p, event, options, value)
		if err != nil {
			return p, err
		}
		p.alignment = fence
		if active != "" {
			full = active
		} else if value == "" || acknowledgements.MatchString(value) {
			return p, nil
		} else if continuation(value) {
			full = text(options.Language, "# Tenetora continuation\nThis is a continue/resume request. Use tenetora-loop or .tenetora/skills/tenetora-loop.md before continuing a bounded check-fix-verify cycle. Do not reload all rules unless task context changed.", "# Tenetora 继续执行\n当前请求继续或恢复任务。优先使用 tenetora-loop 或 .tenetora/skills/tenetora-loop.md，然后继续有界检查、修复与验证。除非任务上下文变化，否则不要重复加载全部规则。")
		} else {
			route, err := taskroute.Build(value)
			if err != nil {
				return p, err
			}
			payload, err := rules.Load(ctx, p.Root, route.Contexts, false)
			if err != nil {
				return p, err
			}
			p.contexts = slices.Clone(route.Contexts)
			p.commands = slices.Clone(route.Commands)
			p.rulesFingerprint = rulesFingerprint(payload)
			full = routeText(route, payload, options.Language)
		}
	}
	if identity != "" && !p.alignment.Reminder {
		full = identity + "\n\n" + full
	}
	p.FullContext = full
	p.FullChars = utf8.RuneCountInString(full)
	p.SourceSHA256 = observation.Hash([]byte(full))
	actual := full
	if p.alignment.Reminder && p.Identity.ConversationID != "" {
		p.sessionHash = observation.HashValue([]string{"alignment-reminder", p.Identity.OwnerID, p.Identity.ConversationID})
		p.rulesFingerprint = p.alignment.Snapshot
		if shown, err := cacheHit(ctx, p, options.Now); err == nil && shown {
			p.CacheState = "warm"
			return p, CheckPrepared(ctx, p)
		}
	}
	if mode == "user-prompt-submit" && len(p.contexts) > 0 && p.sessionHash != "" {
		hit, err := cacheHit(ctx, p, options.Now)
		if err == nil && hit {
			p.ContextMode = "reference"
			p.CacheState = "warm"
			actual = identity + "\n\n" + text(options.Language, "# Tenetora route\nRecommended contexts already loaded this session: ", "# Tenetora 路由\n本会话已经加载上下文：") + strings.Join(p.contexts, ", ") + "\nRule content fingerprint: " + p.rulesFingerprint + text(options.Language, "\nReuse the injected rules only while task context/source remain unchanged. Reload with tenetora rules --context ", "\n只有任务与规则来源保持不变时才能复用；重新加载：tenetora rules --context ") + strings.Join(p.contexts, ",") + text(options.Language, "\nAll matching high-risk guards remain mandatory.", "\n所有匹配的高风险 guard 仍为必需。")
		} else {
			p.CacheState = "cold"
		}
	}
	if p.ContextMode == "reference" {
		actual += "\n\n" + text(options.Language, "Required guard commands:", "必须执行的 guard 命令：")
		for _, command := range p.commands {
			actual += "\n- " + command
		}
	}
	bounded := Bound(p.EventName, actual, options.Language)
	p.Truncated, p.Degraded = bounded.Truncated, bounded.Degraded
	p.BudgetChars, p.HighPriorityOverflow = bounded.BudgetChars, bounded.HighPriorityOverflow
	p.EmittedChars = utf8.RuneCountInString(bounded.Text)
	p.Response.Specific = &SpecificOutput{HookEventName: p.EventName, AdditionalContext: bounded.Text}
	p.CacheEligible = p.ContextMode == "full" && !p.Truncated && p.sessionHash != "" &&
		(len(p.contexts) > 0 || p.alignment.Reminder && p.Identity.ConversationID != "")
	return p, CheckPrepared(ctx, p)
}
func CheckPrepared(ctx context.Context, p Prepared) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.Governed {
		return nil
	}
	store, err := safeio.Open(p.Root)
	if err != nil {
		return safeio.ErrChanged
	}
	defer store.Close()
	return checkPreparedStore(ctx, p, store)
}

func checkPreparedStore(ctx context.Context, p Prepared, store *safeio.Store) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := store.RootInfo()
	if err != nil || !os.SameFile(p.rootInfo, root) || p.rootInfo.Mode() != root.Mode() {
		return safeio.ErrChanged
	}
	directory, err := store.OpenDirectory(".tenetora")
	if err != nil {
		return safeio.ErrChanged
	}
	defer directory.Close()
	info, err := directory.Stat(".")
	if err != nil || !os.SameFile(p.governanceInfo, info) || p.governanceInfo.Mode() != info.Mode() {
		return safeio.ErrChanged
	}
	if p.alignment.Observed {
		current, err := alignmentState(ctx, store, p, p.alignment, p.observedAt)
		if err != nil {
			return err
		}
		if current != p.alignment.Snapshot {
			return safeio.ErrChanged
		}
	}
	if len(p.contexts) > 0 {
		payload, err := rules.Load(ctx, p.Root, p.contexts, false)
		if err != nil {
			return err
		}
		if rulesFingerprint(payload) != p.rulesFingerprint {
			return safeio.ErrChanged
		}
	}
	return nil
}

// RecordExternalEmission is called only after the actual callback output (or
// intentional clean silence). It checks and writes through the same selected
// Store; the prepared namespace fence is also checked under history's lock.
func RecordExternalEmission(ctx context.Context, p Prepared) (observation.Outcome, error) {
	if !externalInputMode(p.Mode) || !p.Governed || p.ExternalStatus == "" {
		return observation.Outcome{Status: "not-applicable"}, nil
	}
	store, err := safeio.Open(p.Root)
	if err != nil {
		return observation.Outcome{Status: "unconfirmed"}, err
	}
	defer store.Close()
	fence := func() error { return checkPreparedStore(ctx, p, store) }
	if err := fence(); err != nil {
		return observation.Outcome{Status: "unconfirmed"}, err
	}
	fact := &observation.Guard{Action: "external-input", Status: p.ExternalStatus, Evaluated: p.ExternalEvaluated}
	return observation.RecordChecked(ctx, store, observation.Event{Type: "guard-action", Source: observation.QuerySource("prompt-guard", fact, "", ""), QueryFinalized: true, Guard: fact}, fence)
}

func stopResponse(ctx context.Context, root string, event map[string]any, options Options, identity hostcontext.Context) (Response, error) {
	status := ""
	for _, key := range []string{"completion_status", "lifecycle_status"} {
		if value, present := event[key]; present {
			text, ok := value.(string)
			if !ok {
				return Response{}, errors.New("completion status must be text")
			}
			if text != "" {
				status = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(text)), "_", "-")
				break
			}
		}
	}
	if slices.Contains([]string{"blocked", "failed", "partial", "partial-verification", "awaiting-user-input", "awaiting-input"}, status) {
		return Response{NonBlocking: true, SystemMessage: text(options.Language, "Tenetora info: this turn ended "+status+". No completion claim is required for this non-completion status.", "Tenetora 提示：本轮状态为 "+status+"；可以正常结束，无需完成凭证。")}, nil
	}
	requested := status == "complete" || status == "completed"
	for _, key := range []string{"completion_workflow", "completion_requested", "require_completion_claim"} {
		if value, present := event[key]; present {
			enabled, ok := value.(bool)
			if !ok {
				return Response{}, errors.New("completion markers must be booleans")
			}
			requested = requested || enabled
		}
	}
	requested = requested || slices.Contains([]string{"1", "true", "yes"}, strings.ToLower(strings.TrimSpace(options.Environment["TENETORA_REQUIRE_COMPLETION_CLAIM"])))
	if !requested {
		return Response{NonBlocking: true, SystemMessage: text(options.Language, "Tenetora info: this turn ended normally. No completion workflow was requested. If declaring completion, run tenetora verification-plan --json and follow reuse/targeted/rerun; record the matching completion claim after required checks. Later commit/push/tag should check the existing proof, not rerun the same checks.", "Tenetora 提示：本轮正常结束，未进入完成声明流程。如果声明完成，请执行 tenetora verification-plan --json 并按 reuse、targeted、rerun 执行；必要检查通过后记录完成凭证。后续提交、推送或打 tag 应复查已有凭证，不重复执行相同检查。")}, nil
	}
	command := options.Environment["TENETORA_COMPLETION_VERIFICATION_COMMAND"]
	for _, key := range []string{"verification_command", "expected_verification_command"} {
		if value, present := event[key]; present {
			candidate, ok := value.(string)
			if !ok {
				return Response{}, errors.New("completion command must be text")
			}
			if candidate != "" {
				command = candidate
				break
			}
		}
	}
	_, err := claim.Check(ctx, root, claim.CheckRequest{Actor: actor(identity), AlignmentID: options.Environment["TENETORA_ALIGNMENT_SESSION_ID"], Kind: "completion", Command: strings.TrimSpace(command)}, options.Now)
	if err == nil {
		return Response{}, nil
	}
	reason := text(options.Language, "Tenetora completion check blocked: no matching native completion proof. Run tenetora guard --action claim --claim-kind completion after required verification and include the returned proof. Host session identity is not task approval.", "Tenetora 完成检查被阻断：缺少匹配的原生完成凭证。必要验证后执行 tenetora guard --action claim --claim-kind completion，并在报告中包含返回凭证。宿主会话身份不代表任务批准。")
	if strings.TrimSpace(command) == "" {
		reason = text(options.Language, "claim-verification-command-required: provide the exact verification command before requesting completion.", "claim-verification-command-required：请求完成前必须提供精确的验证命令。") + " " + reason
	}
	return Response{Decision: "block", Reason: Bound("Stop", reason, options.Language).Text}, nil
}
func SessionStart(raw []byte, root, platform, language string, environment map[string]string) (Response, error) {
	p, err := Prepare(context.Background(), "session-start", raw, Options{Root: root, Platform: platform, Language: language, Environment: environment, Now: time.Now().UTC()})
	return p.Response, err
}

// AppendContext rebudgets the final message, including onboarding additions,
// before emission. Numeric observation facts use this actual full/final text.
func AppendContext(p Prepared, extra, lang string) Prepared {
	if extra == "" {
		return p
	}
	full := p.FullContext
	if full != "" {
		full += "\n"
	}
	full += extra
	p.FullContext = full
	p.FullChars = utf8.RuneCountInString(full)
	p.SourceSHA256 = observation.Hash([]byte(full))
	bounded := Bound(p.EventName, full, lang)
	p.Truncated, p.Degraded = bounded.Truncated, bounded.Degraded
	p.BudgetChars, p.HighPriorityOverflow = bounded.BudgetChars, bounded.HighPriorityOverflow
	p.EmittedChars = utf8.RuneCountInString(bounded.Text)
	p.Response.Specific = &SpecificOutput{HookEventName: p.EventName, AdditionalContext: bounded.Text}
	p.CacheEligible = p.CacheEligible && !p.Truncated
	return p
}

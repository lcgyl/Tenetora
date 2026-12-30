package hook

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/commitguard"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
)

type precommitState struct {
	selection    *precommitSelection
	protection   *localenv.Snapshot
	message      *precommitMessage
	result       *commitguard.Result
	deadline     time.Time
	denial       string
	finalized    bool
	managedHooks bool
	language     string
}

func precommitDeny(code, lang string) Response {
	reason := text(lang, "Tenetora blocked this operation because its safety/commit guard could not confirm the selected input. Preserve local environment files, review the selected Git scope and commit message, and rerun the check. Code: ", "Tenetora 已阻止本次操作：安全或提交门禁无法确认当前输入。请保留本地环境文件，复核目标 Git 范围和提交说明后重试。代码：") + code
	if code == "nonportable-cli-fallback" {
		reason = text(lang, "Tenetora blocked a non-portable Python CLI fallback. Reinstall the managed Go release and use its installed tenetora command; do not load another host's skill runtime or persist PYTHONPATH aliases.", "Tenetora 已阻止不可移植的 Python CLI fallback。请重新安装受管 Go 发行版，使用其安装的 tenetora 命令；不要加载其他宿主的 skill runtime 或保存 PYTHONPATH alias。")
	}
	if code == "managed-git-hooks-required" {
		reason = text(lang, "Tenetora blocked this commit because its effective Git index is created only when Git runs. Install and verify both managed native Git Hooks with `tenetora hooks --install`, then retry without Hook bypass options. The canonical index is not a substitute for this commit's effective index.", "Tenetora 已阻止本次提交：实际有效索引要到 Git 执行时才产生。请先使用 `tenetora hooks --install` 安装并验证两个受管原生 Git Hook，再在不绕过 Hook 的情况下重试。普通索引不能代替本次提交的有效索引。")
	}
	return Response{Specific: &SpecificOutput{HookEventName: "PreToolUse", PermissionDecision: "deny", PermissionDecisionReason: Bound("PreToolUse", reason, lang).Text}}
}

func precommitFindingCode(value string) bool {
	if value == "" || len(value) > 96 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}

func precommitDenyFindings(response Response, result *commitguard.Result, lang string) Response {
	if result == nil || response.Specific == nil {
		return response
	}
	lines := []string{}
	for _, check := range result.Checks {
		if check.Status != "fail" || !precommitFindingCode(check.Name) || !precommitFindingCode(check.Code) {
			continue
		}
		line := check.Name + ": " + check.Code
		for _, code := range check.Failures {
			if precommitFindingCode(code) && len(line) < 400 {
				line += "; " + code
			}
		}
		lines = append(lines, line)
		if len(lines) >= 8 {
			break
		}
	}
	if len(lines) > 0 {
		response.Specific.PermissionDecisionReason = Bound("PreToolUse", response.Specific.PermissionDecisionReason+"\n"+strings.Join(lines, "\n"), lang).Text
	}
	return response
}

func precommitDestructive(event map[string]any, command string) bool {
	name, _ := event["tool_name"].(string)
	if name == "" {
		name, _ = event["name"].(string)
	}
	name = strings.ToLower(strings.TrimSpace(name))
	for _, marker := range []string{"delete", "remove", "unlink", "rename", "move", "truncate", "shred", "write", "edit", "patch"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	inspection, _ := InspectShellCommand(command)
	executable := filepath.Base(strings.ReplaceAll(inspection.Executable, "\\", "/"))
	for _, marker := range []string{"rm", "mv", "unlink", "rename", "shred", "truncate"} {
		if strings.EqualFold(executable, marker) {
			return true
		}
	}
	return inspection.HasRedirection || inspection.HasTruncate
}

func precommitPathMention(text, path string) bool {
	boundary := func(b byte) bool {
		return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '.' || b == '-'
	}
	for start := 0; start <= len(text)-len(path); {
		offset := strings.Index(text[start:], path)
		if offset < 0 {
			return false
		}
		offset += start
		end := offset + len(path)
		if (offset == 0 || !boundary(text[offset-1])) && (end == len(text) || !boundary(text[end])) {
			return true
		}
		start = offset + 1
	}
	return false
}

func precommitInputText(event map[string]any, command string) string {
	raw, _ := json.Marshal(event["tool_input"])
	var value strings.Builder
	value.Grow(len(command) + 2*len(raw) + 2)
	value.WriteString(command)
	value.WriteByte(' ')
	value.Write(raw)
	var appendStrings func(any)
	appendStrings = func(input any) {
		switch x := input.(type) {
		case string:
			value.WriteByte(' ')
			value.WriteString(x)
		case []any:
			for _, item := range x {
				appendStrings(item)
			}
		case map[string]any:
			for _, item := range x {
				appendStrings(item)
			}
		}
	}
	appendStrings(event["tool_input"])
	return strings.ReplaceAll(value.String(), "\\", "/")
}

func precommitProtected(root string, paths []string) []string {
	values := []string{}
	for _, relative := range paths {
		path := filepath.Join(root, filepath.FromSlash(relative))
		values = append(values, path)
		if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != path {
			values = append(values, resolved)
		}
	}
	return values
}

// Static operands and structured tool paths share the physically selected tool
// cwd. No variable/glob/command substitution is evaluated. This supplemental
// identity check preserves the frozen raw-text controls without reducing a
// project path to an unbound basename that would also match another directory.
func precommitStaticProtected(ctx context.Context, event map[string]any, command, cwd string, protected []string) (bool, error) {
	candidates := []string{}
	lexed := lexGitShell(command)
	limited := lexed.limited
	add := func(value string) {
		if len(candidates) >= MaxGitCommandWords {
			limited = true
			return
		}
		candidates = append(candidates, value)
	}
	for _, token := range lexed.tokens {
		if !token.operator && !token.dynamic && token.assignment == "" {
			add(token.text)
		}
	}
	var collect func(any, bool)
	collect = func(value any, pathField bool) {
		if limited {
			return
		}
		switch x := value.(type) {
		case string:
			if pathField {
				add(x)
			}
		case []any:
			for _, item := range x {
				collect(item, pathField)
			}
		case map[string]any:
			for key, item := range x {
				field := strings.ToLower(strings.ReplaceAll(key, "_", ""))
				pathKey := strings.HasSuffix(field, "path") || strings.HasSuffix(field, "paths") || field == "file" || field == "filename" || field == "source" || field == "destination" || field == "target"
				collect(item, pathKey)
			}
		}
	}
	collect(event["tool_input"], false)
	if limited {
		return false, errors.New("local-env-static-input-limit")
	}
	for _, raw := range candidates {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if raw == "" || len(raw) > 4096 || strings.ContainsRune(raw, 0) {
			continue
		}
		path := strings.ReplaceAll(raw, "\\", "/")
		if !filepath.IsAbs(path) {
			path = cwd + string(filepath.Separator) + filepath.FromSlash(path)
		}
		resolved, err := precommitPhysicalOperand(path)
		if err != nil {
			return false, err
		}
		for _, expected := range protected {
			if resolved == expected {
				return true, nil
			}
		}
	}
	return false, ctx.Err()
}

// Eval the original component string before any Clean/Join/Abs operation.
// A missing ordinary suffix can be attached only to a proved physical parent;
// a missing prefix followed by dot/parent components remains indeterminate.
func precommitPhysicalOperand(raw string) (string, error) {
	current := raw
	tail := []string{}
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			info, e := os.Stat(resolved)
			if e != nil || len(tail) > 0 && !info.IsDir() {
				return "", errors.New("local-env-static-path-unresolved")
			}
			for index := len(tail) - 1; index >= 0; index-- {
				if tail[index] == "" || tail[index] == "." || tail[index] == ".." {
					return "", errors.New("local-env-static-path-unresolved")
				}
				resolved += string(filepath.Separator) + tail[index]
			}
			return resolved, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", errors.New("local-env-static-path-unresolved")
		}
		// An existing dangling link is not a missing ordinary suffix. Its
		// unresolved target must not be invented from the link's basename.
		if _, namedErr := os.Lstat(current); !errors.Is(namedErr, fs.ErrNotExist) {
			return "", errors.New("local-env-static-path-unresolved")
		}
		index := strings.LastIndexAny(current, string(filepath.Separator))
		if index < 0 {
			return "", errors.New("local-env-static-path-unresolved")
		}
		tail = append(tail, current[index+1:])
		if index == len(filepath.VolumeName(current)) {
			current = current[:index] + string(filepath.Separator)
		} else {
			current = current[:index]
		}
		if current == raw || len(tail) > 4096 {
			return "", errors.New("local-env-static-path-unresolved")
		}
	}
}

func preparePrecommit(ctx context.Context, p Prepared, event map[string]any, options Options, store *safeio.Store) (Prepared, error) {
	if err := checkPreparedStore(ctx, p, store); err != nil {
		return p, errors.New("precommit-selected-governance-changed")
	}
	s := p.precommit
	s.language = options.Language
	command := s.selection.command
	destructive := precommitDestructive(event, command)
	if destructive || s.selection.invocation.Matched {
		protection, err := localenv.ReadSnapshot(store)
		if err != nil {
			s.denial = "local-env-registry-unavailable"
		} else {
			s.protection = &protection
			if destructive {
				input := precommitInputText(event, command)
				absolute := precommitProtected(p.Root, protection.Paths)
				paths := append(append([]string{}, protection.Paths...), absolute...)
				for _, path := range paths {
					if path != "" && precommitPathMention(input, filepath.ToSlash(path)) {
						s.denial = "registered-local-environment-mutation"
						break
					}
				}
				if s.denial == "" && len(absolute) > 0 {
					matched, err := precommitStaticProtected(ctx, event, command, s.selection.toolCWD, absolute)
					if err != nil {
						s.denial = "local-env-static-input-unavailable"
					} else if matched {
						s.denial = "registered-local-environment-mutation"
					}
				}
			}
		}
	}
	normalized := strings.ToLower(strings.ReplaceAll(command, "\\", "/"))
	if s.denial == "" && (strings.Contains(normalized, "agent_harness.cli") || strings.Contains(normalized, "tenetora.cli") && strings.Contains(normalized, "pythonpath") && precommitSkillRuntime(normalized)) {
		s.denial = "nonportable-cli-fallback"
	}
	if s.denial == "" {
		s.denial = s.selection.deny
	}
	if s.denial != "" || !s.selection.invocation.Matched {
		if s.denial != "" {
			p.Response, p.Silent = precommitDeny(s.denial, options.Language), false
		}
		return p, ctx.Err()
	}
	s.deadline = time.Now().Add(20 * time.Second)
	if s.selection.implicit {
		// The app verifies exact native Hook sources. No canonical-index guard
		// runs here: Git's later Hook observes the actual effective index.
		return p, ctx.Err()
	}
	guardContext, cancel := context.WithDeadline(ctx, s.deadline)
	defer cancel()
	if err := s.selection.bindConfig(guardContext); err != nil {
		s.denial = "unsupported-or-unavailable-git-configuration"
	} else {
		protected := precommitProtected(p.Root, s.protection.Paths)
		head := func(parent context.Context) ([]byte, error) {
			return precommitGit(parent, s.selection.gitRoot, "show", "-s", "--format=%B", "HEAD")
		}
		message, err := loadPrecommitMessage(guardContext, s.selection.invocation, protected, head)
		s.message = message
		if err != nil {
			s.denial = "commit-message-source-unavailable-or-protected"
		} else {
			result, err := commitguard.Run(guardContext, p.Root, commitguard.Options{Operation: s.selection.invocation.Operation, GitPath: s.selection.gitRoot, Message: message.Text, RequireMessage: s.selection.invocation.Operation == "commit"})
			s.result = &result
			if err != nil || guardContext.Err() != nil {
				s.result.Status = "fail"
				s.denial = "commit-guard-unavailable-or-deadline"
			}
		}
	}
	if ctx.Err() != nil {
		return p, ctx.Err()
	}
	if s.denial != "" {
		p.Response, p.Silent = precommitDeny(s.denial, options.Language), false
	}
	return p, nil
}

func precommitSkillRuntime(command string) bool {
	for _, host := range []string{".agents", ".claude", ".codex", ".cursor", ".opencode", ".pi", ".zcode", ".pi/agent"} {
		for _, name := range []string{"tenetora", "agent-harness"} {
			if strings.Contains(command, host+"/skills/"+name+"/cli") {
				return true
			}
		}
	}
	return false
}

func precommitAdvisory(result commitguard.Result, lang string) Bounded {
	message := text(lang, "Tenetora commit guard passed. This check does not authorize commit/push. ", "Tenetora 提交门禁已通过；此检查不授权 commit/push。")
	for _, check := range result.Checks {
		if check.Name == "independent-review" {
			switch check.Code {
			case "independent-review-passed":
				message += text(lang, "Matching independent review is recorded.", "已记录匹配的独立审查。")
			case "independent-review-passed-soft-boundary":
				message += text(lang, "Matching review used prompt-only enforcement; it was not permission-isolated.", "匹配的审查仅使用 prompt-only 约束，未进行权限隔离。")
			case "independent-review-stale", "independent-review-subject-changed", "independent-review-rebind-eligible":
				message += text(lang, "independent-review-stale: the review covers a different Git snapshot; rerun the review or use an explicit scoped rebind.", "independent-review-stale：审查对应的是不同的 Git snapshot；请重新审查，或执行明确的范围重绑定。")
			case "independent-review-evidence-inconsistent", "independent-review-evidence-unavailable":
				message += text(lang, "Independent review evidence is unavailable or inconsistent; rerun the review before relying on it.", "独立审查证据不可用或不一致；依赖它之前请重新执行审查。")
			case "independent-review-unavailable":
				message += text(lang, "Independent dispatch was unavailable; this change remains unreviewed.", "独立调度不可用；当前变更仍标记为未经独立审查。")
			default:
				message += text(lang, "No passed independent review is recorded; dispatch a code-reviewer when a second perspective is needed. This reminder is advisory.", "当前尚无通过的独立审查记录；需要第二视角时请调度 code-reviewer，此提醒不阻断操作。")
			}
		}
		if check.Name == "change-impact" && check.Status == "warn" {
			message += text(lang, "\nChange-impact warning. Review preflight evidence before further shared-contract edits.", "\n变更影响提示。继续修改共享契约前，请复核预检证据。")
			for _, path := range check.Paths[:min(len(check.Paths), 3)] {
				if source.CanonicalGitPath(path) {
					message += "\n- " + inputguard.RedactOutput(path)
				}
			}
		}
	}
	return Bound("PreToolUse", message, lang)
}

// ManagedCommitRequest is a narrow request to bind this target's installed
// native Hooks. It carries no guard result or operation authorization.
type ManagedCommitRequest struct {
	Root     string
	Deadline time.Time
}

func PrecommitManagedHookRequest(p Prepared) (ManagedCommitRequest, bool) {
	if p.Mode != "pre-tool-commit" || !p.Governed || p.precommit == nil {
		return ManagedCommitRequest{}, false
	}
	s := p.precommit
	if !s.selection.implicit || s.denial != "" || s.selection.gitRoot == "" {
		return ManagedCommitRequest{}, false
	}
	return ManagedCommitRequest{Root: p.Root, Deadline: s.deadline}, true
}

// ResolvePrecommitManagedHooks consumes only the app's exact bound status. The
// app retains and validates that binding before/after the real output boundary.
func ResolvePrecommitManagedHooks(p Prepared, verified bool) Prepared {
	if _, required := PrecommitManagedHookRequest(p); !required {
		return p
	}
	p.precommit.managedHooks = verified
	if !verified {
		p.precommit.denial = "managed-git-hooks-required"
		if p.precommit.finalized {
			p.Response, p.Silent = precommitDeny(p.precommit.denial, p.precommit.language), false
			p.SourceSHA256 = observation.HashValue(p.Response)
			p.FullChars, p.EmittedChars = 0, 0
		}
	}
	return p
}

func precommitFence(ctx context.Context, p Prepared) error {
	store, err := safeio.Open(p.Root)
	if err != nil {
		return errors.New("precommit-source-changed")
	}
	defer store.Close()
	return precommitFenceStore(ctx, p, store)
}

func precommitFenceStore(ctx context.Context, p Prepared, store *safeio.Store) error {
	s := p.precommit
	if err := s.selection.check(ctx); err != nil {
		return err
	}
	err := checkPreparedStore(ctx, p, store)
	if err != nil {
		return err
	}
	if s.protection != nil {
		if err = localenv.ValidateSnapshot(store, *s.protection); err != nil {
			return errors.New("precommit-protection-changed")
		}
	}
	if s.message != nil {
		if err = s.message.Check(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// FinalizePrecommit closes the Run -> input/target -> Observe -> terminal fence
// chain immediately before actual output. Internal deadline failures deny/0;
// parent cancellation and the original selected root boundary remain errors.
func FinalizePrecommit(ctx context.Context, p Prepared, lang string) (Prepared, error) {
	if p.Mode != "pre-tool-commit" || !p.Governed || p.precommit == nil {
		return p, ctx.Err()
	}
	s := p.precommit
	if s.finalized {
		return p, errors.New("precommit-already-finalized")
	}
	s.finalized = true
	if err := s.selection.directories[0].check(); err != nil {
		return p, errors.New("precommit-selected-root-changed")
	}
	guardContext := ctx
	cancel := func() {}
	if !s.deadline.IsZero() {
		guardContext, cancel = context.WithDeadline(ctx, s.deadline)
	}
	defer cancel()
	if err := precommitFence(guardContext, p); err != nil {
		s.denial = "precommit-input-changed-or-deadline"
	}
	if s.result != nil && s.denial == "" && s.result.Status == "pass" {
		result := commitguard.Observe(guardContext, p.Root, *s.result)
		s.result = &result
		if err := precommitFence(guardContext, p); err != nil {
			s.denial = "precommit-terminal-input-changed"
		}
		if s.denial == "" && result.Status == "pass" {
			subject, err := source.CaptureGuardSubject(guardContext, p.Root, s.selection.gitRoot, result.Operation)
			if err != nil || subject.Review.Fingerprint != result.Subject {
				s.denial = "precommit-terminal-git-subject-changed"
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return p, err
	}
	if guardContext.Err() != nil {
		s.denial = "commit-guard-deadline"
	}
	if s.selection.implicit && !s.managedHooks && s.denial == "" {
		s.denial = "managed-git-hooks-required"
	}
	if s.result != nil && s.result.Status != "pass" && s.denial == "" {
		s.denial = "commit-guard-failed"
	}
	var advisory *Bounded
	if s.denial != "" {
		if s.result != nil {
			s.result.Status = "fail"
			s.result.ClaimProofs = []string{}
		}
		p.Response, p.Silent = precommitDenyFindings(precommitDeny(s.denial, lang), s.result, lang), false
	} else if s.selection.implicit && s.managedHooks {
		context := text(lang, "Verified managed native Git Hooks will check this commit's actual effective index and message when Git runs. No canonical-index guard was substituted, no current guard pass is claimed, and this advisory does not authorize the operation.", "已验证的受管原生 Git Hook 将在 Git 执行时检查本次提交的真实有效索引与消息。此处没有使用普通索引替代检查，也没有声明当前门禁通过；此提示不授权执行操作。")
		bounded := Bound("PreToolUse", context, lang)
		advisory = &bounded
	} else if s.result != nil {
		bounded := precommitAdvisory(*s.result, lang)
		advisory = &bounded
	}
	if advisory != nil {
		p.Response = Response{Specific: &SpecificOutput{HookEventName: "PreToolUse", AdditionalContext: advisory.Text}}
		p.Silent = false
		p.FullChars = advisory.SourceChars
		p.EmittedChars = utf8.RuneCountInString(advisory.Text)
		p.BudgetChars = advisory.BudgetChars
		p.Truncated, p.Degraded, p.HighPriorityOverflow = advisory.Truncated, advisory.Degraded, advisory.HighPriorityOverflow
	}
	p.SourceSHA256 = observation.HashValue(p.Response)
	return p, nil
}

// RecordPrecommitEmission runs only after protocol output (or intended silence)
// succeeded. An activity failure never changes a deny into an allow.
func RecordPrecommitEmission(ctx context.Context, p Prepared) error {
	if p.precommit == nil || p.precommit.result == nil || !p.precommit.finalized {
		return nil
	}
	store, err := safeio.Open(p.Root)
	if err != nil {
		return errors.New("precommit-activity-source-changed")
	}
	defer store.Close()
	fence := func() error { return precommitFenceStore(ctx, p, store) }
	if err := fence(); err != nil {
		return errors.New("precommit-activity-source-changed")
	}
	result := commitguard.ObserveActivityChecked(ctx, store, *p.precommit.result, fence)
	if result.Activity != nil && result.Activity.Status == "unconfirmed" {
		return errors.New("precommit-activity-unconfirmed")
	}
	return ctx.Err()
}

// Context observations for this mode use the same original namespace contract
// as its guard activity; the app must not reopen and append into a replacement.
func RecordPrecommitContextEmission(ctx context.Context, p Prepared) error {
	if p.precommit == nil || !p.precommit.finalized || p.FullChars <= 0 {
		return nil
	}
	store, err := safeio.Open(p.Root)
	if err != nil {
		return errors.New("precommit-context-source-changed")
	}
	defer store.Close()
	fence := func() error { return precommitFenceStore(ctx, p, store) }
	if err = fence(); err != nil {
		return err
	}
	full, emitted := int64(p.FullChars), int64(p.EmittedChars)
	_, err = observation.RecordChecked(ctx, store, observation.Event{Type: "context-injection", Source: observation.Source{Kind: "context-emission", SHA256: p.SourceSHA256}, QueryFinalized: true, Context: &observation.Context{Mode: p.ContextMode, FullChars: full, EmittedChars: emitted, EstimatedCharsSaved: max(int64(0), full-emitted), EstimateBasis: "heuristic_chars_div_4", BudgetChars: int64(p.BudgetChars), EstimatedTokens: float64(emitted) / 4, TokenEstimateBasis: "heuristic_chars_div_4", Truncated: p.Truncated, Degraded: p.Degraded, HighPriorityOverflow: p.HighPriorityOverflow}}, fence)
	return err
}

// ClosePrepared releases explicitly selected message descriptors on every app
// exit, including preparation/cancellation/output failure.
func ClosePrepared(p Prepared) {
	if p.precommit != nil && p.precommit.message != nil {
		p.precommit.message.Close()
	}
}

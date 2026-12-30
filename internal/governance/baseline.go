package governance

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
)

var initIDPattern = lazypattern.New(`^ginit-[0-9a-f]{32}$`)

type BaselineFile struct {
	Path    string
	Content []byte
	Mode    fs.FileMode
	Default bool
}

var minimalDefaults = map[string]bool{
	".tenetora/rules/agent-control.md": true, ".tenetora/rules/git-safety.md": true, ".tenetora/rules/prompt-injection.md": true, ".tenetora/rules/security-boundary.md": true, ".tenetora/rules/subagent-dispatch.md": true, ".tenetora/rules/verification-claims.md": true,
	".tenetora/workflows/decision-alignment.md": true, ".tenetora/workflows/change-impact-preflight.md": true, ".tenetora/workflows/end-to-end-skeleton-first.md": true, ".tenetora/workflows/untrusted-input.md": true,
	".tenetora/skills/decision-interview.md": true, ".tenetora/skills/prompt-guard.md": true, ".tenetora/templates/alignment-handoff.md": true, ".tenetora/templates/implementation-plan.md": true,
	".tenetora/templates/subagents/code-reviewer.spec.md": true, ".tenetora/templates/subagents/security-auditor.spec.md": true, ".tenetora/templates/subagents/codebase-scout.spec.md": true, ".tenetora/templates/subagents/implementer.spec.md": true,
}

const privateInitIgnore = ".cache/\nlocal/\nagents/claude-local.md\ntmp/\n.tenetora-init-pub-*\n.tenetora-write-*\n.tenetora-remove-*\nstate/go-v1/\nstate/commit-hooks.json\nstate/alignment-session.json\nstate/alignment-sessions/\nstate/alignment-history/\nstate/verification-runs/\nstate/completion-commits/\nstate/completion-locks/\nstate/alignment-lifecycle.json\nstate/delegation-state.json\nstate/local-env.json\nstate/.*.lock\nchanges/backups/\nchanges/*-update-diff.patch\nchanges/update-candidates/\nchanges/archive/update-candidates/\n"

func generatedBaselineFile(files []BaselineFile, relative string) *BaselineFile {
	for n := range files {
		if files[n].Path == relative {
			return &files[n]
		}
	}
	return nil
}

func jsonDocument(value any) []byte {
	raw, _ := json.MarshalIndent(value, "", "  ")
	return append(raw, '\n')
}
func baselineMarkdownTable(evidence Evidence) string {
	var out strings.Builder
	out.WriteString("| Name | Command | Source |\n| --- | --- | --- |\n")
	type commandGroup struct {
		name    string
		command string
		sources []string
	}
	groups := map[string]*commandGroup{}
	for _, item := range evidence.Commands {
		if !safeFactCommand.MatchString(item.Command) {
			continue
		}
		key := item.Name + "\x00" + item.Command
		group := groups[key]
		if group == nil {
			group = &commandGroup{name: item.Name, command: item.Command}
			groups[key] = group
		}
		if !slices.Contains(group.sources, item.Source) {
			group.sources = append(group.sources, item.Source)
		}
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		group := groups[key]
		slices.Sort(group.sources)
		source := group.sources[0]
		if len(group.sources) > 1 {
			source += fmt.Sprintf(" (+%d more)", len(group.sources)-1)
		}
		fmt.Fprintf(&out, "| %s | %s | %s |\n", sourceCodeSpan(group.name), sourceCodeSpan(group.command), sourceCodeSpan(source))
	}
	if len(evidence.Commands) == 0 {
		out.WriteString("| Unknown | No project verification command discovered | Project evidence |\n")
	}
	return out.String()
}
func baselineIndex(tools []string, defaults map[string][]byte, options InitOptions) string {
	var out strings.Builder
	out.WriteString("# Runtime Index\n\n- Runtime contract: `README.md`\n- Start: `workflows/task-start.md`\n- Rules: `rules/project.md`, `rules/security.md`, `rules/testing.md`, `rules/git.md`\n- Facts: `wiki/project-map.md`, `wiki/technology.md`, `wiki/architecture.md`\n- Verify: `workflows/verification.md`\n- Native checks: `tenetora run-all`\n\n## Tool Entries\n\n")
	for _, tool := range tools {
		fmt.Fprintf(&out, "- `agents/%s.md`\n", tool)
	}
	out.WriteString("\n## Packaged Defaults\n\n")
	targets := []string{}
	for target := range defaults {
		if options.Defaults == "missing" && (options.Profile != "minimal" || minimalDefaults[target]) {
			targets = append(targets, target)
		}
	}
	slices.Sort(targets)
	for _, target := range targets {
		fmt.Fprintf(&out, "- `%s` (installed only when missing)\n", strings.TrimPrefix(target, Canonical+"/"))
	}
	if options.Defaults == "off" {
		out.WriteString("Defaults are off. Optional contracts are not installed; use the matching installed lifecycle skill on demand. This profile may not satisfy full validation.\n")
	}
	if options.Defaults == "suggest" {
		out.WriteString("Defaults are suggestions under `changes/default-candidates/`; they are not active project rules.\n")
	}
	return out.String()
}
func baselineReadme(tools []string, evidencePath string) string {
	return "# Project Harness\n\n`.tenetora/` is the shared AI-agent context directory for this repository.\n\n## Runtime Contract\n\n1. Read `INDEX.md`, this contract, and `workflows/task-start.md`.\n2. Route unclear tasks with `tenetora route --message \"<request>\"`; load `tenetora rules --context <task-type>` before edits.\n3. Independent repositories require explicit parent/all/selected scope before initialization or update.\n4. Resolve material user-owned choices before restricted work; an alignment is not permission to commit, push or publish.\n5. Shared-contract changes require the change-impact preflight before edits and fresh rescan/verification after them.\n6. Run the matching commit, external-input, rules or verification claim guard at its action boundary.\n7. Use partial-verification unless one confirmed goal has actual covering completion evidence. Include proof and claim kind in reports.\n8. Keep user-authored rules; file generation is not project semantic review.\n\n## Entries and Data\n\n- Tool entries: " + strings.Join(tools, ", ") + ".\n- Project facts: `" + evidencePath + "`; commands and architecture are inferred from declared sources, not executed observations.\n- Canonical context: rules/workflows/skills/wiki/docs/templates. Changes and extraction reports are history.\n- Private native execution/transaction state is under `state/go-v1/` and never inherited from old Python state.\n- Optional defaults follow the selected mode; an INDEX entry is not evidence that an omitted default was installed.\n\nKeep durable rules, workflows and project knowledge in `.tenetora/`; use root entries as thin compatibility adapters. Do not commit, push or publish without the user's separate authorization.\n"
}
func nativeGuardrailWrapper(check string) string {
	return nativeGuardrailShell(check, "../../..")
}

func nativeGuardrailShell(check, projectRelative string) string {
	selection := ""
	if check != "" {
		selection = " --only " + check
	}
	return "#!/bin/sh\nset -eu\nproject=$(CDPATH= cd -- \"${0%/*}/" + projectRelative + "\" && pwd)\n" +
		"runtime_home=\"${TENETORA_HOME:-${HOME:?}/.tenetora}\"\nexec \"$runtime_home/bin/tenetora\" run-all --path \"$project\"" + selection + " \"$@\"\n"
}

func nativeWorktreeVerifyShell(evidence Evidence) string {
	commands := map[string]bool{}
	for _, item := range evidence.Commands {
		name := strings.ToLower(item.Name)
		lower := strings.ToLower(item.Command)
		longRunning := false
		for _, part := range longCommandParts.Split(name, -1) {
			if slices.Contains([]string{"dev", "preview", "serve", "server", "start", "watch"}, part) {
				longRunning = true
			}
		}
		parts := longCommandParts.Split(lower, -1)
		onlyLong := len(parts) > 0
		for _, part := range parts {
			if part != "" && !slices.Contains([]string{"dev", "preview", "serve", "server", "start", "watch"}, part) {
				onlyLong = false
			}
		}
		if safeFactCommand.MatchString(item.Command) && !longRunning && !onlyLong {
			commands[item.Command] = true
		}
	}
	ordered := make([]string, 0, len(commands))
	for command := range commands {
		ordered = append(ordered, command)
	}
	slices.Sort(ordered)
	var out strings.Builder
	out.WriteString("#!/bin/sh\nset -eu\n\n")
	out.WriteString("BRANCH=\"${1:-HEAD}\"\nWORKTREE_DIR=\"${TMPDIR:-/tmp}/tenetora-verify-$(date +%s)\"\n\n")
	out.WriteString("run_check() {\n  echo \"[tenetora] $1\"\n  sh -c \"$1\"\n}\n\n")
	out.WriteString("echo \"Creating verification worktree at $WORKTREE_DIR\"\ngit worktree add \"$WORKTREE_DIR\" \"$BRANCH\"\n")
	out.WriteString("trap 'git worktree remove \"$WORKTREE_DIR\" --force >/dev/null 2>&1 || true' EXIT\ncd \"$WORKTREE_DIR\"\n\n")
	if len(ordered) == 0 {
		out.WriteString("echo \"No safe project verification command detected; read .tenetora/workflows/verification.md\"\n")
		return out.String()
	}
	for _, command := range ordered {
		fmt.Fprintf(&out, "run_check %q\n", command)
	}
	return out.String()
}
func nativeGuardrailCMD(check string) string {
	selection := ""
	if check != "" {
		selection = " --only " + check
	}
	return "@echo off\r\nsetlocal DisableDelayedExpansion\r\nset \"runtime_home=%TENETORA_HOME%\"\r\n" +
		"if not defined runtime_home set \"runtime_home=%USERPROFILE%\\.tenetora\"\r\n" +
		"\"%runtime_home%\\bin\\tenetora.exe\" run-all --path \"%~dp0..\\..\\..\"" + selection + " %*\r\nexit /b %errorlevel%\r\n"
}

// GenerateBaseline materializes data only. It neither writes files nor treats
// generated context as model-reviewed or as observed execution evidence.
func GenerateBaseline(project InitProjectPreview, options InitOptions, now time.Time, id string, existing *Manifest) ([]BaselineFile, error) {
	return generateBaseline(project, options, now, id, existing, runtime.GOOS)
}

func generateBaseline(project InitProjectPreview, options InitOptions, now time.Time, id string, existing *Manifest, targetOS string) ([]BaselineFile, error) {
	if !initIDPattern.MatchString(id) || now.IsZero() {
		return nil, errors.New("invalid initialization generation identity or clock")
	}
	options = defaultInitOptions(options)
	options.Profile = project.Profile
	revision, defaults, err := tenetora.ProjectDefaultPack()
	if err != nil {
		return nil, err
	}
	files := map[string]BaselineFile{}
	put := func(relative, text string) { files[relative] = BaselineFile{relative, []byte(text), 0600, false} }
	putShell := func(relative, text string) {
		// Windows uses its private file profile for both shell and CMD text.
		// On POSIX the shell helpers are also directly executable.
		mode := fs.FileMode(0700)
		if targetOS == "windows" {
			mode = 0600
		}
		files[relative] = BaselineFile{relative, []byte(text), mode, false}
	}
	moduleFiles, err := moduleEvidenceFiles(project.Facts, id, project.moduleHints)
	if err != nil {
		return nil, err
	}
	for _, file := range moduleFiles {
		files[file.Path] = file
	}
	if cache := factCacheFile(project.Facts.factCache); cache != nil {
		files[cache.Path] = *cache
	}
	for relative, text := range coreTemplateText {
		put(relative, text)
	}
	// Fresh installations and explicit compatibility exports share one managed
	// adapter format. Authored existing entries still require their normal
	// ownership/adoption checks in the writer.
	put("AGENTS.md", string(sourceEntryAdapter(MigrationCandidate{Source: "AGENTS.md", Scope: "project"}, Canonical+"/agents/generic.md")))
	for target := range defaults {
		delete(files, target)
	}
	date := now.UTC().Format("2006-01-02")
	evidencePath := Canonical + "/changes/" + date + "-" + id + "-extraction-evidence.json"
	reportPath := Canonical + "/changes/" + date + "-" + id + "-extraction-report.md"
	files[evidencePath] = BaselineFile{evidencePath, jsonDocument(project.Facts), 0600, false}
	put(reportPath, "# Project Extraction\n\nSource: `"+evidencePath+"`\n\nClassification: `"+project.Facts.Classification+"`. Project facts are inferred; project commands were not run by initialization.\n\n"+baselineMarkdownTable(project.Facts)+"\nSemantic review is required before project-specific architecture or rules are confirmed.\n")
	put(Canonical+"/INDEX.md", baselineIndex(project.Tools, defaults, options))
	put(Canonical+"/README.md", baselineReadme(project.Tools, evidencePath))
	put(Canonical+"/.gitignore", privateInitIgnore)
	put(Canonical+"/profile.json", string(jsonDocument(map[string]any{"version": 1, "profile": project.Profile, "defaults_mode": options.Defaults, "entry_path": "rules -> claim -> run-all"})))
	put(Canonical+"/state/current-evidence.json", string(jsonDocument(map[string]any{"version": 1, "current": map[string]string{"evidence": evidencePath, "report": reportPath, "update_id": id}})))
	put(Canonical+"/state/features.json", string(jsonDocument(map[string]any{"version": 1, "features": []any{}, "schema": map[string]string{"id": "stable feature id", "status": "backlog|planned|in_progress|blocked|done", "source": "requirement, issue, or design doc path", "verification": "command or evidence path"}})))
	put(Canonical+"/state/loop-state.json", string(jsonDocument(map[string]any{"version": 3, "revision": 0, "session_id": "", "owner_id": "", "conversation_id": "", "tool": "unknown", "status": "idle", "current_goal": "", "policy": map[string]any{"auto_trigger": "user-message-or-tool-routing-only", "background_execution": false}, "alignment": map[string]string{}, "transitions": []any{}})))
	manifest := map[string]json.RawMessage{}
	if existing != nil {
		for key, value := range existing.Fields {
			manifest[key] = append([]byte{}, value...)
		}
	}
	assign := func(key string, value any) { manifest[key], _ = json.Marshal(value) }
	if existing == nil {
		assign("schema_version", 1)
		assign("product", "tenetora")
		assign("product_name", "Tenetora")
		assign("layout", Canonical)
		assign("layout_version", 1)
		assign("project_id", "tn-"+id[:20])
		assign("created_at", now.UTC().Format(time.RFC3339))
		assign("updated_at", now.UTC().Format(time.RFC3339))
		assign("created_by_version", buildinfo.Version)
		assign("ownership", map[string]string{"ecosystem": "tenetora", "project_content_policy": "preserve-project-owned", "managed_content_policy": "replace-only-while-exact-default"})
		assign("semantic_review_status", "required")
		if project.Governance.Status == "absent" && options.Defaults == "missing" {
			assign("defaults_version", revision)
			assign("defaults_review_origin", "fresh-runtime-pack")
		}
	}
	put(Canonical+"/manifest.json", string(jsonDocument(manifest)))
	projectMap := "# Project Map\n\nSource: `" + evidencePath + "`\n\n"
	technology := "# Technology\n\nSource: `" + evidencePath + "`\n\n"
	architecture := "# Architecture\n\nSource: `" + evidencePath + "`\n\nInference: The module boundaries below are extracted from source layout and build declarations; confirm responsibilities by semantic review.\n\n"
	for _, module := range project.Facts.Modules {
		summary := "- `" + module.Name + "`: " + module.Responsibility + ". Sources: " + strings.Join(module.Sources, ", ") + ".\n"
		projectMap += summary
		architecture += summary
		technology += "- `" + module.Name + "`: " + strings.Join(module.Technologies, ", ") + ".\n"
	}
	if len(project.Facts.Modules) == 0 {
		projectMap += "Unknown: No source modules were inferred.\n"
		technology += "Unknown: No build technology was inferred.\n"
		architecture += "Unknown: No source architecture was inferred.\n"
	}
	put(Canonical+"/wiki/project-map.md", projectMap)
	put(Canonical+"/wiki/technology.md", technology)
	put(Canonical+"/wiki/architecture.md", architecture)
	put(Canonical+"/workflows/verification.md", "# Verification\n\nSource: `"+evidencePath+"`\n\nRun only a check that covers the actual change. The commands below are project-declared candidates; initialization did not execute them.\n\n"+baselineMarkdownTable(project.Facts)+"\nRun `tenetora run-all --path .` for native baseline checks; record observed evidence before a verification claim. Windows behavior requires a native Windows runner.\n")
	put(Canonical+"/guardrails/quality-gates.md", "# Quality Gates\n\nSource: `"+evidencePath+"`\n\nProject-declared candidates require review before promotion into CI or a custom hook.\n\n"+baselineMarkdownTable(project.Facts)+"\nNative baseline: `tenetora run-all`. No project command is executed by initialization.\n")
	put(Canonical+"/guardrails/ci.md", "# CI Guardrails\n\nReview project verification candidates before enabling them in CI. Run `tenetora run-all --path .` with a verified native CLI.\n")
	put(Canonical+"/guardrails/lint-rules.md", "# Lint Rules\n\nUse only linters supported by the extracted project evidence; a declared command is a candidate until reviewed.\n")
	for _, item := range []struct{ name, check string }{{"run-all", ""}, {"secret-scan", "secret"}, {"local-path-scan", "local-path"}, {"stale-doc-scan", "stale-doc"}} {
		relative := Canonical + "/guardrails/checks/" + item.name + ".sh"
		putShell(relative, nativeGuardrailWrapper(item.check))
		put(Canonical+"/guardrails/checks/"+item.name+".cmd", nativeGuardrailCMD(item.check))
	}
	for _, rule := range project.Facts.GuardrailRules {
		kind, _ := rule["type"].(string)
		name, check := "", ""
		if kind == "test-framework-drift" {
			name = "test-framework-drift-scan"
			check = "test-framework"
		}
		if kind == "dependency-version-drift" {
			name = "dependency-version-drift-scan"
			check = "dependency-version"
		}
		if name != "" {
			relative := Canonical + "/guardrails/checks/" + name + ".sh"
			putShell(relative, nativeGuardrailWrapper(check))
			put(Canonical+"/guardrails/checks/"+name+".cmd", nativeGuardrailCMD(check))
		}
	}
	putShell(Canonical+"/automation/worktree-verify.sh", nativeWorktreeVerifyShell(project.Facts))
	for _, name := range []string{"doc-gardening", "cleanup-agent", "environment-review", "dependency-review"} {
		put(Canonical+"/automation/"+name+".md", "# "+name+"\n\nReview current evidence before changing project context. Preserve user data and request explicit permission for destructive cleanup or external operations.\n")
	}
	for _, tool := range project.Tools {
		put(Canonical+"/agents/"+tool+".md", "# "+tool+" Entry\n\nRead `.tenetora/README.md`, project map, rules, and task workflows. Keep local tool config as a compatibility entry; preserve authored rules and verify before claims.\n")
	}
	for _, role := range []string{"researcher", "planner", "implementer", "reviewer", "debugger", "gardener"} {
		put(Canonical+"/agents/"+role+".md", "# "+role+"\n\nRead the runtime contract, project map, architecture, task-start and verification workflow. Stay within the assigned task and tool boundaries. Report sources, decisions, actual verification and unknowns.\n")
	}
	if project.Profile == "minimal" {
		put(Canonical+"/docs/minimal-governance.md", "# Minimal Governance\n\nEntry path: rules -> claim -> run-all. Add project-specific rules after source review, execute a real relevant check before partial-verification, then run `tenetora run-all`. Required safety contracts remain; selecting minimal never deletes existing full-profile files.\n")
	}
	if options.Defaults != "off" {
		for target, content := range defaults {
			if project.Profile == "minimal" && !minimalDefaults[target] {
				continue
			}
			relative := target
			if options.Defaults == "suggest" {
				relative = Canonical + "/changes/default-candidates/" + strings.TrimPrefix(target, Canonical+"/")
			}
			files[relative] = BaselineFile{relative, append([]byte{}, content...), 0600, true}
		}
	}
	if len(project.Sources) > 0 {
		planPath := Canonical + "/changes/" + date + "-" + id + "-migration-plan.json"
		rows := []map[string]any{}
		markdown := "# Source Migration Plan\n\n| Source | Scope | Kind | Action | Target | Security |\n| --- | --- | --- | --- | --- | --- |\n"
		for _, source := range project.Sources {
			action := options.Migrate
			if action == "ask" {
				action = "plan"
			}
			status := "not-applicable"
			if source.Assessment != nil {
				status = source.Assessment.Status
			}
			target := CandidateTarget(source, action, options.Gitignore == "yes" || project.harnessIgnored)
			rows = append(rows, map[string]any{"source": source.Source, "scope": source.Scope, "kind": source.Kind, "action": action, "target": target, "source_sha256": source.SourceSHA256, "assessment": source.Assessment})
			markdown += "| " + sourceCodeSpan(source.Source) + " | " + source.Scope + " | " + source.Kind + " | " + action + " | " + sourceCodeSpan(target) + " | " + status + " |\n"
		}
		put(planPath, string(jsonDocument(map[string]any{"version": 1, "sources": rows, "authorization_eligible": false})))
		put(strings.TrimSuffix(planPath, ".json")+".md", markdown)
	}
	put(Canonical+"/changes/README.md", "# Harness Changes\n\nKeep project context changes and actual validation evidence here. Private native transaction state belongs under state/go-v1.\n")
	put(Canonical+"/changes/INDEX.md", "# Change Index\n\n- `"+path.Base(evidencePath)+"`: project extraction evidence\n- `"+path.Base(reportPath)+"`: extraction report\n")
	targets := []string{}
	for target := range files {
		targets = append(targets, target)
	}
	slices.Sort(targets)
	result := []BaselineFile{}
	for _, target := range targets {
		result = append(result, files[target])
	}
	return result, nil
}

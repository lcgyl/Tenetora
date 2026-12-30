package governance

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func (p *projectRepairPlan) missingDefaults(targets []string) ([]string, error) {
	missing := []string{}
	for _, target := range targets {
		input, err := p.read(target)
		if err != nil {
			return nil, err
		}
		if !input.exists {
			missing = append(missing, target)
		}
	}
	return missing, nil
}
func (p *projectRepairPlan) lifecycleRepairs() error {
	if !p.selectedFix("skeleton-first-planning") && !p.selectedFix("alignment-lifecycle") && !p.selectedFix("subagent-governance") {
		return nil
	}
	ready := true
	for _, target := range []string{Canonical + "/README.md", Canonical + "/INDEX.md", Canonical + "/workflows/task-start.md"} {
		input, err := p.read(target)
		if err != nil {
			return err
		}
		ready = ready && input.exists
	}
	if !ready {
		return nil
	}
	task := Canonical + "/workflows/task-start.md"
	for _, fix := range []struct {
		code                      string
		targets, markers, ignores []string
		gate                      string
	}{
		{"skeleton-first-planning", []string{Canonical + "/workflows/end-to-end-skeleton-first.md", Canonical + "/templates/implementation-plan.md"}, []string{"end-to-end-skeleton-first.md", "applicable` or `exempt"}, nil, "## End-to-End Skeleton Planning Gate\n\n- For implementation planning, load `tenetora rules --context planning` and `.tenetora/workflows/end-to-end-skeleton-first.md`.\n- Every implementation plan records the workflow as `applicable` or `exempt` with a reason. Applicable plans define participating boundaries, the minimum safe skeleton, its verification gate, and deferred refinement before deep component work.\n"},
		{"alignment-lifecycle", []string{Canonical + "/workflows/decision-alignment.md", Canonical + "/skills/decision-interview.md", Canonical + "/templates/alignment-handoff.md"}, []string{"decision-alignment.md", "tenetora guard --action alignment"}, []string{"state/alignment-session.json", "state/alignment-sessions/", "state/alignment-history/", "state/alignment-lifecycle.json", "state/.*.lock", "state/go-v1/"}, "## Decision Alignment Gate\n\n- For high-risk or materially ambiguous work, follow `.tenetora/workflows/decision-alignment.md` before restricted planning or execution.\n- Enforce the current goal with `tenetora guard --action alignment --goal \"<goal>\" --risk-level <low|medium|high>`.\n"},
		{"subagent-governance", []string{Canonical + "/rules/subagent-dispatch.md", Canonical + "/templates/subagents/code-reviewer.spec.md", Canonical + "/templates/subagents/security-auditor.spec.md", Canonical + "/templates/subagents/codebase-scout.spec.md", Canonical + "/templates/subagents/implementer.spec.md"}, []string{"subagent-dispatch.md"}, []string{".cache/subagents/", "state/delegation-state.json", "state/go-v1/"}, "## Subagent Dispatch Gate\n\n- Read `.tenetora/rules/subagent-dispatch.md` when independent review or parallel work materially improves reliability; use the bounded role contracts. The platform dispatches agents; Tenetora only records and observes.\n"},
	} {
		if !p.selectedFix(fix.code) {
			continue
		}
		missing, err := p.missingDefaults(fix.targets)
		if err != nil {
			return err
		}
		raw, err := p.current(task)
		if err != nil {
			return err
		}
		next := string(raw)
		if fix.code == "alignment-lifecycle" && !strings.Contains(next, "tenetora guard --action alignment") {
			next = strings.ReplaceAll(next, "agent-harness guard --action alignment", "tenetora guard --action alignment")
		}
		missingGate := false
		for _, marker := range fix.markers {
			missingGate = missingGate || !strings.Contains(next, marker)
		}
		ignore, err := p.current(Canonical + "/.gitignore")
		if err != nil {
			return err
		}
		missingIgnore := false
		for _, entry := range fix.ignores {
			if fix.code == "subagent-governance" && entry == ".cache/subagents/" && projectRepairIgnored(string(ignore), ".cache/") {
				continue
			}
			missingIgnore = missingIgnore || !projectRepairIgnored(string(ignore), entry)
		}
		if len(missing) == 0 && !missingGate && !missingIgnore && next == string(raw) {
			continue
		}
		item := ProjectRepairItem{Code: fix.code, Source: "Tenetora lifecycle defaults", Target: strings.Join(fix.targets, ", "), Recoverable: true, Reason: "Missing-only defaults and bounded task-start/ignore repair; existing project-owned content is preserved."}
		p.add(item)
		for _, target := range missing {
			body, ok := p.defaults[target]
			if !ok {
				return errors.New("required repair default is absent from the embedded pack")
			}
			if err := p.write(target, body, false); err != nil {
				return err
			}
		}
		if missingGate {
			next = strings.TrimRight(next, "\r\n") + "\n\n" + fix.gate
		}
		if next != string(raw) {
			if err := p.write(task, []byte(next), false); err != nil {
				return err
			}
		}
		if missingIgnore {
			if err := p.appendIgnore(Canonical+"/.gitignore", fix.ignores...); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *projectRepairPlan) localTarget() (string, error) {
	rootIgnore, _, err := p.text(".gitignore")
	if err != nil {
		return "", err
	}
	private := projectRepairIgnored(rootIgnore, Canonical+"/")
	probe := Canonical + "/__tenetora_project_repair_probe__"
	observed, err := source.ObserveLifecyclePrivacy(p.ctx, p.store.Path(), []string{probe})
	if err != nil {
		return "", err
	}
	if observed.Index.PolicySHA != "" {
		private = observed.Private[probe] && source.VerifyLifecyclePrivateStorage(p.ctx, p.store.Path(), Canonical) == nil
	}
	if private {
		return Canonical + "/agents/claude-local.md", nil
	}
	return Canonical + "/local/agents/claude-local.md", nil
}

func (p *projectRepairPlan) backupCandidates() ([]string, error) {
	base := Canonical + "/changes/backups"
	entries, err := p.store.ReadDirBounded(p.ctx, base, 256)
	if errors.Is(err, fs.ErrNotExist) {
		p.backupListings[base] = []string{}
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("project repair backup directory is unsafe or exceeds its bound")
	}
	names := []string{}
	candidates := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
		mode, err := p.store.EntryKind(base + "/" + entry.Name())
		if err != nil {
			return nil, errors.New("project repair backup entry is redirected or unavailable")
		}
		if !mode.IsDir() {
			continue
		}
		selected := base + "/" + entry.Name() + "/entrypoints/CLAUDE.local.md"
		input, err := p.read(selected)
		if err != nil {
			return nil, err
		}
		if input.exists {
			candidates = append(candidates, selected)
		}
	}
	p.backupListings[base] = names
	slices.Sort(candidates)
	return candidates, nil
}
func (p *projectRepairPlan) validateBackup(selected string, raw []byte) error {
	metadata, err := p.read(selected + ".metadata.json")
	if err != nil {
		return err
	}
	if !metadata.exists {
		return nil
	} // frozen Python backups predate native sidecars
	var value struct {
		Version int    `json:"version"`
		Path    string `json:"path"`
		SHA     string `json:"sha256"`
		Mode    uint32 `json:"mode"`
	}
	if strictjson.DecodeFields(metadata.raw, &value, "version", "path", "sha256", "mode") != nil {
		return errors.New("project repair backup metadata is invalid")
	}
	if value.SHA != digest(raw) || value.Version != 1 || value.Path != "CLAUDE.local.md" || value.Mode > 0777 {
		return errors.New("project repair original backup digest differs from its sidecar")
	}
	return nil
}

func (p *projectRepairPlan) claudeRepairs() error {
	for _, local := range []bool{false, true} {
		code, selected, target := "claude-entrypoint", "CLAUDE.md", Canonical+"/agents/claude.md"
		if local {
			code, selected = "claude-local-entrypoint", "CLAUDE.local.md"
		}
		if !p.selectedFix(code) {
			continue
		}
		input, err := p.read(selected)
		if err != nil {
			return err
		}
		if !input.exists {
			continue
		}
		text := string(input.raw)
		legacy, managed := projectRepairLegacyClaude.MatchString(text), projectRepairClaude.MatchString(text)
		if local {
			legacy = strings.Contains(text, "AGENT_HARNESS_ENTRYPOINT_START name=claude-local")
			managed = strings.Contains(text, "TENETORA_ENTRYPOINT_START name=claude-local")
			target, err = p.localTarget()
			if err != nil {
				return err
			}
		}
		omitted := []string{}
		if local {
			for _, candidate := range []string{Canonical + "/agents/claude-local.md", Canonical + "/local/agents/claude-local.md"} {
				if candidate != target && !strings.Contains(text, candidate) {
					continue
				}
				body, exists, err := p.text(candidate)
				if err != nil {
					return err
				}
				if exists && projectRepairOmitted(body) {
					omitted = append(omitted, candidate)
				}
			}
		}
		unmanaged := !managed && !legacy && strings.TrimSpace(text) != ""
		wrong := local && managed && !strings.Contains(text, target)
		targetInput, err := p.read(target)
		if err != nil {
			return err
		}
		missingManagedTarget := managed && !targetInput.exists
		if !legacy && !unmanaged && !wrong && len(omitted) == 0 && !missingManagedTarget {
			continue
		}
		item := ProjectRepairItem{Code: code, Source: selected, Target: target, Recoverable: true, Reason: "Back up source guidance and rewrite only the thin canonical adapter."}
		content := input.raw
		contentSource := selected
		if legacy {
			content = nil
			item.Reason = "Rewrite retired thin adapter without migrating adapter text as authored guidance."
		}
		if !local && missingManagedTarget {
			item.Recoverable = false
			item.Reason = "Managed Claude guidance target is missing; preserve the adapter and recover original guidance before rewriting it."
			content = nil
		}
		if local && (managed || legacy) {
			content = nil
			contentSource = ""
			if wrong || !targetInput.exists {
				for _, candidatePath := range []string{Canonical + "/agents/claude-local.md", Canonical + "/local/agents/claude-local.md"} {
					if candidatePath == target || !strings.Contains(text, candidatePath) {
						continue
					}
					candidate, err := p.read(candidatePath)
					if err != nil {
						return err
					}
					if !candidate.exists || strings.TrimSpace(string(candidate.raw)) == "" || projectRepairOmitted(string(candidate.raw)) || bytes.Equal(candidate.raw, projectRepairLocalPointer()) || strings.Contains(string(candidate.raw), "_ENTRYPOINT_START name=claude-local") {
						continue
					}
					if contentSource != "" && !bytes.Equal(content, candidate.raw) {
						item.Recoverable = false
						item.Reason = "Multiple referenced local guidance sources disagree; preserve all originals for explicit recovery."
						break
					}
					content, contentSource = candidate.raw, candidatePath
				}
			}
			if contentSource == "" && (len(omitted) > 0 || !targetInput.exists || wrong) {
				candidates, err := p.backupCandidates()
				if err != nil {
					return err
				}
				for n := len(candidates) - 1; n >= 0; n-- {
					candidate, err := p.read(candidates[n])
					if err != nil {
						return err
					}
					if strings.TrimSpace(string(candidate.raw)) == "" || strings.Contains(string(candidate.raw), "_ENTRYPOINT_START name=claude-local") || projectRepairOmitted(string(candidate.raw)) {
						continue
					}
					if err := p.validateBackup(candidates[n], candidate.raw); err != nil {
						return err
					}
					content, contentSource = candidate.raw, candidates[n]
					item.BackupSource = contentSource
					break
				}
				if contentSource == "" && (len(omitted) > 0 || missingManagedTarget) {
					item.Recoverable = false
					item.Reason = "Original local guidance is omitted and no readable original backup is available; preserve current files and recover manually."
				}
			}
		}
		if item.Recoverable && len(content) > 0 {
			assessment, err := AssessRuleImport(p.ctx, p.store.Path(), contentSource, target)
			if err != nil {
				return err
			}
			if assessment.Status == "blocked" || assessment.SourceHash != digest(content) {
				item.Recoverable = false
				item.Reason = "Original guidance failed the existing source safety assessment; preserve it for explicit review."
			}
		}
		p.add(item)
		if !item.Recoverable {
			continue
		}
		if local {
			p.private = uniqueSorted(append(p.private, target))
			if strings.HasPrefix(target, Canonical+"/local/") {
				if err := p.appendIgnore(".gitignore", Canonical+"/local/"); err != nil {
					return err
				}
			}
		}
		current, err := p.current(target)
		if err != nil {
			return err
		}
		if legacy && !targetInput.exists && len(content) == 0 {
			current = []byte("# Claude Agent Entry\n\nRead `.tenetora/README.md` first.\n")
		}
		if local && projectRepairOmitted(string(current)) {
			lines := []string{}
			for _, line := range strings.Split(string(current), "\n") {
				if strings.Contains(line, "Content omitted because local-only.") || strings.Contains(line, "Content omitted because the source may contain credentials or local-only configuration.") || strings.Contains(line, "Content omitted because the local source is not targeted at an ignored harness location.") {
					continue
				}
				lines = append(lines, line)
			}
			current = []byte(strings.TrimSpace(strings.Join(lines, "\n")))
		}
		if len(content) > 0 {
			kind := "agent"
			if local {
				kind = "local-agent"
			}
			candidate := MigrationCandidate{Source: selected, Scope: "project", Kind: kind, SourceSHA256: digest(content), body: string(content)}
			if !retainedSourceGuidance(string(current), candidate) {
				body := sourceMigrationHeader(candidate, true) + strings.TrimSpace(string(content)) + "\n" + sourceMigrationEnd(candidate)
				current = append(bytes.TrimRight(current, "\r\n"), []byte("\n\n"+body)...)
			}
		}
		if len(current) > 0 {
			if err := p.write(target, current, false); err != nil {
				return err
			}
		}
		if local && len(content) > 0 && target != Canonical+"/agents/claude-local.md" {
			shared, exists, err := p.text(Canonical + "/agents/claude-local.md")
			if err != nil {
				return err
			}
			if exists && projectRepairOmitted(shared) {
				if err := p.write(Canonical+"/agents/claude-local.md", projectRepairLocalPointer(), false); err != nil {
					return err
				}
			}
		}
		candidate := MigrationCandidate{Source: selected, Scope: "project", Kind: "agent"}
		if local {
			candidate.Kind = "local-agent"
		}
		adapter := sourceEntryAdapter(candidate, target)
		if len(adapter) == 0 {
			return errors.New("project repair entrypoint adapter is unavailable")
		}
		if err := p.write(selected, adapter, true); err != nil {
			return err
		}
	}
	return nil
}

func projectRepairBackupPath(id, selected string) string {
	return path.Join(Canonical, "changes/backups", id, "entrypoints", selected)
}

// This one immutable, credential-free pointer is also the closed shared-core
// exception contract. No appended data, alternate path, or new-file operation
// is equivalent to it; original source bytes remain in private rollback assets.
func projectRepairLocalPointer() []byte { return []byte(sharedClaudeLocalRepairPointer) }

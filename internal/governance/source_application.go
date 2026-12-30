package governance

import (
	"bytes"
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"reflect"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

func sourceEntrypointPath(relative string) bool {
	if !validReference(relative) || publicFact(relative) != relative {
		return false
	}
	if relative == "AGENTS.md" || relative == "CLAUDE.md" || relative == "CLAUDE.local.md" {
		return true
	}
	for _, prefix := range []string{".cursor/rules/", ".claude/rules/"} {
		if strings.HasPrefix(relative, prefix) && !strings.Contains(strings.TrimPrefix(relative, prefix), "/") {
			return true
		}
	}
	return false
}
func managedEntry(name, body string) []byte {
	return []byte("<!-- TENETORA_ENTRYPOINT_START name=" + name + " hash=" + digest([]byte(body))[:12] + " -->\n" + strings.TrimRight(body, "\n") + "\n<!-- TENETORA_ENTRYPOINT_END name=" + name + " -->\n")
}
func sourceEntryAdapter(candidate MigrationCandidate, target string) []byte {
	if candidate.Scope != "project" {
		return nil
	}
	switch candidate.Source {
	case "AGENTS.md":
		return managedEntry("agents", strings.ReplaceAll(coreTemplateText["AGENTS.md"], Canonical+"/agents/generic.md", target))
	case "CLAUDE.md":
		return managedEntry("claude", "# Claude Entry\n\n@AGENTS.md\n\nThis repository uses `.tenetora/` as the shared AI-agent context directory.\n\nClaude-specific notes live in `"+target+"`.\n\nKeep this file as a thin compatibility entry. Do not duplicate stable rules here; update `.tenetora/` instead.\n")
	case "CLAUDE.local.md":
		return managedEntry("claude-local", "# Claude Local Entry\n\n@AGENTS.md\n\nThis file is a local-only Claude Code entrypoint. Read `.tenetora/README.md` and `"+target+"` for local-only Claude preferences.\n\nKeep this file as a thin compatibility entry. Do not duplicate stable rules here; when `.tenetora/` is tracked, personal preferences belong under ignored `.tenetora/local/`.\n")
	}
	for _, entry := range []struct{ prefix, name string }{{".cursor/rules/", "cursor-rule"}, {".claude/rules/", "claude-rule"}} {
		if !strings.HasPrefix(candidate.Source, entry.prefix) {
			continue
		}
		body := "# Tenetora Rule Adapter\n\nThis repository uses `.tenetora/` as the shared AI-agent context directory.\n\nThe previous rule content was migrated to `" + target + "`.\n\nKeep this file as a thin compatibility entry. Do not duplicate stable rules here; update `.tenetora/rules/` instead.\n"
		if entry.name == "cursor-rule" {
			body = "---\ndescription: Tenetora managed rule adapter\nalwaysApply: true\n---\n\n" + body
		}
		return managedEntry(entry.name, body)
	}
	return nil
}
func equivalentSourceGuidance(current, incoming string) bool {
	canonicalLines := func(text string) string {
		result := []string{}
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(line)
			line = guidanceBullet.ReplaceAllString(line, "")
			if line != "" {
				result = append(result, line)
			}
		}
		return strings.Join(result, "\n")
	}
	available, required := canonicalLines(current), canonicalLines(incoming)
	if required == "" {
		return false
	}
	if available != required {
		return false
	}
	for _, span := range updateFenceRanges(incoming) {
		if !strings.Contains(strings.ReplaceAll(current, "\r\n", "\n"), strings.TrimSpace(strings.ReplaceAll(incoming[span[0]:span[1]], "\r\n", "\n"))) {
			return false
		}
	}
	return true
}

var migratedSourceHeading = lazypattern.New(`(?m)^## Migrated from [^\r\n]+(?:\r?\n|$)`)

// Reuse only a whole equivalent document or an exact framed import block.
// Arbitrary matching examples/prose cannot authorize an entrypoint handoff.
func retainedSourceGuidance(current string, candidate MigrationCandidate) bool {
	if equivalentSourceGuidance(current, candidate.body) {
		return true
	}
	ranges := updateFenceRanges(current)
	for _, rewrites := range []bool{false, true} {
		expected := strings.TrimSpace(sourceMigrationHeader(candidate, rewrites) + strings.TrimSpace(candidate.body) + "\n" + sourceMigrationEnd(candidate))
		for offset := 0; offset < len(current); {
			n := strings.Index(current[offset:], expected)
			if n < 0 {
				break
			}
			position := offset + n
			if !updatePositionInFence(ranges, position) {
				return true
			}
			offset = position + len(expected)
		}
	}
	headings := migratedSourceHeading.FindAllStringIndex(current, -1)
	active := [][2]int{}
	for _, heading := range headings {
		if !updatePositionInFence(ranges, heading[0]) {
			active = append(active, [2]int{heading[0], heading[1]})
		}
	}
	if len(active) > 0 && equivalentSourceGuidance(current[:active[0][0]], candidate.body) {
		return true
	}
	for n, heading := range active {
		end := len(current)
		if n+1 < len(active) {
			end = active[n+1][0]
		}
		block := current[heading[0]:end]
		for _, rewrites := range []bool{false, true} {
			expected := sourceMigrationHeader(candidate, rewrites) + strings.TrimSpace(candidate.body) + "\n"
			if equivalentSourceGuidance(block, expected) {
				return true
			}
		}
	}
	return false
}
func plannedInitVersion(store *safeio.Store, relative string, writes []initWrite) ([]byte, fs.FileMode, bool, error) {
	for _, write := range writes {
		if write.Path == relative {
			return write.After, write.AfterMode, !write.Delete, nil
		}
	}
	return readInitVersion(store, relative)
}
func upsertSourceWrite(store *safeio.Store, relative string, after []byte, mode fs.FileMode, entrypoint bool, project *InitProjectPreview, writes *[]initWrite) error {
	if !initTargetAllowed(relative) && !(entrypoint && sourceEntrypointPath(relative)) {
		return errors.New("source application target is outside its selected namespace")
	}
	if protectedProjectPath(relative, project.Facts.inputProtection.Paths) {
		return errors.New("registered local data cannot be changed by source application")
	}
	before, beforeMode, exists, err := readInitVersion(store, relative)
	if err != nil {
		return err
	}
	project.metadataInputs[relative] = ""
	if exists {
		project.metadataInputs[relative] = digest(before)
	}
	if project.metadataLimits == nil {
		project.metadataLimits = map[string]int64{}
	}
	project.metadataLimits[relative] = maxInitFileBytes
	for n := range *writes {
		if (*writes)[n].Path == relative {
			(*writes)[n].After = after
			(*writes)[n].AfterMode = mode
			(*writes)[n].Entrypoint = entrypoint
			return nil
		}
	}
	if bytes.Equal(before, after) {
		return nil
	}
	*writes = append(*writes, initWrite{Path: relative, Before: before, After: after, BeforePresent: exists, BeforeMode: beforeMode, AfterMode: mode, Entrypoint: entrypoint})
	return nil
}
func appendPlannedIgnore(store *safeio.Store, entry string, project *InitProjectPreview, writes *[]initWrite) error {
	raw, mode, exists, err := plannedInitVersion(store, ".gitignore", *writes)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == entry {
			return nil
		}
	}
	after := append([]byte{}, raw...)
	if len(after) > 0 && after[len(after)-1] != '\n' {
		after = append(after, '\n')
	}
	after = append(after, []byte(entry+"\n")...)
	if !exists {
		mode = 0600
	}
	return upsertSourceWrite(store, ".gitignore", after, mode, false, project, writes)
}
func harnessIgnoredForSources(ctx context.Context, store *safeio.Store, options InitOptions) (bool, error) {
	if options.Gitignore == "yes" {
		return true, nil
	}
	files, err := source.CaptureLifecycleFiles(ctx, store.Path())
	if err != nil {
		return false, err
	}
	if !files.Git {
		return false, nil
	}
	return source.VerifyLifecyclePrivateStorage(ctx, store.Path(), Canonical) == nil, nil
}
func sourceMigrationHeader(candidate MigrationCandidate, rewrites bool) string {
	header := "\n\n## Migrated from " + sourceCodeSpan(candidate.Source) + "\n\n- Scope: " + sourceCodeSpan(candidate.Scope) + "\n- Kind: " + sourceCodeSpan(candidate.Kind) + "\n- Source SHA-256: " + sourceCodeSpan(candidate.SourceSHA256) + "\n"
	if rewrites {
		header += "- Original source preserved in the private source backup.\n\n"
	} else {
		header += "- Source file left unchanged.\n\n"
	}
	return header
}
func sourceMigrationEnd(candidate MigrationCandidate) string {
	return "<!-- TENETORA_IMPORT_END sha256=" + candidate.SourceSHA256 + " -->\n"
}
func sourceMigrationBlock(candidate MigrationCandidate, current string, rewrites bool) string {
	header := sourceMigrationHeader(candidate, rewrites)
	if candidate.Kind == "tool-config" {
		return header + "Content omitted because the source may contain credentials or local-only configuration.\n" + sourceMigrationEnd(candidate)
	}
	if retainedSourceGuidance(current, candidate) {
		return header + "Content omitted because equivalent guidance already exists in target.\n" + sourceMigrationEnd(candidate)
	}
	return header + strings.TrimSpace(candidate.body) + "\n" + sourceMigrationEnd(candidate)
}

// Source bodies were frozen and assessed by inventory. This planner mutates
// only a proposed write set; safety is independently rechecked at publication.
func planSourceApplication(ctx context.Context, store *safeio.Store, project *InitProjectPreview, options InitOptions, ruleView map[string]string, writes *[]initWrite, actions *[]InitFileResult) (bool, error) {
	if options.Migrate != "transfer" && options.Migrate != "merge" {
		return false, nil
	}
	if HasBlockedRuleImports(project.Sources) {
		return false, errors.New("rule import blocked by safety preflight; review --migrate plan; force cannot bypass it")
	}
	ignored, err := harnessIgnoredForSources(ctx, store, options)
	if err != nil {
		return false, err
	}
	project.harnessIgnored = ignored
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return false, err
	}
	changed := false
	transferred := map[string]bool{}
	for _, candidate := range project.Sources {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		target := CandidateTarget(candidate, options.Migrate, ignored)
		if !validReference(target) || !strings.HasPrefix(target, Canonical+"/") || protectedProjectPath(target, protection.Paths) {
			return false, errors.New("migration target is not a selected safe governance path")
		}
		before, _, exists, err := readInitVersion(store, target)
		if err != nil {
			return false, err
		}
		project.metadataInputs[target] = ""
		if exists {
			project.metadataInputs[target] = digest(before)
		}
		if project.metadataLimits == nil {
			project.metadataLimits = map[string]int64{}
		}
		project.metadataLimits[target] = maxInitFileBytes
		adapter := sourceEntryAdapter(candidate, target)
		if len(adapter) > 0 && candidate.SourceSHA256 == digest(adapter) {
			if !exists {
				return false, errors.New("managed entrypoint target is missing; preserve source and recover imported guidance")
			}
			*actions = append(*actions, InitFileResult{candidate.Source, "skip-unchanged-managed-entrypoint"})
			continue
		}
		current, mode, planned, err := plannedInitVersion(store, target, *writes)
		if err != nil {
			return false, err
		}
		if !planned {
			mode = 0600
		}
		if options.Migrate == "transfer" && (exists || transferred[target]) {
			*actions = append(*actions, InitFileResult{target, "skip-existing-transfer-target"})
			if options.Entrypoints == "merge" && len(adapter) > 0 && !retainedSourceGuidance(string(current), candidate) {
				if !exists && transferred[target] {
					*actions = append(*actions, InitFileResult{candidate.Source, "preserve-colliding-untransferred-entrypoint"})
					continue
				}
				return false, errors.New("existing transfer target does not retain source guidance; source entrypoint preserved")
			}
		} else {
			after := []byte{}
			if candidate.Kind == "skill" {
				after = []byte(SkillPointer(candidate))
			} else {
				marker := "## Migrated from " + sourceCodeSpan(candidate.Source)
				metadataMatches := strings.Contains(string(current), marker) && strings.Contains(string(current), "- Source SHA-256: "+sourceCodeSpan(candidate.SourceSHA256))
				guidanceRetained := retainedSourceGuidance(string(current), candidate)
				if metadataMatches && (guidanceRetained || candidate.Kind == "tool-config" && strings.Contains(string(current), sourceMigrationBlock(candidate, string(current), false))) {
					*actions = append(*actions, InitFileResult{target, "skip-unchanged-migrated-source"})
				} else {
					base := current
					if options.Migrate == "transfer" && !exists {
						base = nil
					}
					rewrites := options.Entrypoints == "merge" && len(adapter) > 0
					for _, planned := range *writes {
						if planned.Path == candidate.relative && !bytes.Equal(planned.After, []byte(candidate.body)) {
							rewrites = true
						}
					}
					after = append(append([]byte{}, base...), []byte(sourceMigrationBlock(candidate, string(base), rewrites))...)
				}
			}
			if len(after) > 0 && !bytes.Equal(current, after) {
				if len(after) > maxInitFileBytes {
					return false, errors.New("migrated content exceeds recoverable size bound")
				}
				if err := upsertSourceWrite(store, target, after, mode, false, project, writes); err != nil {
					return false, err
				}
				changed = true
				if strings.HasPrefix(target, Canonical+"/rules/") && strings.HasSuffix(target, ".md") {
					ruleView[target] = string(after)
				}
				*actions = append(*actions, InitFileResult{target, "apply-source-" + options.Migrate})
			}
			if options.Migrate == "transfer" {
				transferred[target] = true
			}
		}
		if candidate.Kind == "local-agent" {
			if !ignored {
				if err := appendPlannedIgnore(store, Canonical+"/local/", project, writes); err != nil {
					return false, err
				}
			}
			project.privateSourceTargets = uniqueSorted(append(project.privateSourceTargets, target))
		}
		if options.Entrypoints == "plan" || len(adapter) == 0 {
			continue
		}
		if options.Entrypoints == "merge" {
			final, _, present, err := plannedInitVersion(store, target, *writes)
			if err != nil || !present || !retainedSourceGuidance(string(final), candidate) {
				return false, errors.New("planned target does not retain ordered source guidance; source entrypoint preserved")
			}
		}
		if candidate.Scope != "project" || !sourceEntrypointPath(candidate.relative) {
			return false, errors.New("entrypoint path is not a selected project adapter")
		}
		raw, mode, exists, err := readInitVersion(store, candidate.relative)
		if err != nil || !exists || digest(raw) != candidate.SourceSHA256 {
			return false, errors.New("captured entrypoint source changed before backup")
		}
		backup := changesRoot + "/backups/" + project.generationID + "/entrypoints/" + candidate.relative
		for _, artifact := range []initUpdateArtifact{{backup, raw, true}, {backup + ".metadata.json", jsonDocument(map[string]any{"version": 1, "path": candidate.Source, "sha256": digest(raw), "mode": uint32(mode)}), true}} {
			if _, err := appendInitArtifact(ctx, store, artifact, project, writes, actions); err != nil {
				return false, err
			}
		}
		if options.Entrypoints == "merge" {
			if err := upsertSourceWrite(store, candidate.relative, adapter, mode, true, project, writes); err != nil {
				return false, err
			}
			changed = true
			*actions = append(*actions, InitFileResult{candidate.Source, "write-thin-entrypoint"})
		}
	}
	return changed, nil
}

func sourceApplicationOverlay(writes []initWrite) map[string][]byte {
	result := map[string][]byte{}
	for _, write := range writes {
		if write.BeforePresent && !write.Delete && !strings.HasPrefix(write.Path, Canonical+"/") && (sourceEntrypointPath(write.Path) || write.Path == ".gitignore") && !bytes.Equal(write.Before, write.After) {
			result[write.Path] = bytes.Clone(write.After)
		}
	}
	return result
}

func buildInitWritePlan(ctx context.Context, store *safeio.Store, project *InitProjectPreview, options InitOptions, now time.Time, id string, existing *Manifest) ([]BaselineFile, []initWrite, []InitFileResult, error) {
	baseInputs := map[string]string{}
	for p, v := range project.metadataInputs {
		baseInputs[p] = v
	}
	baseLimits := map[string]int64{}
	for p, v := range project.metadataLimits {
		baseLimits[p] = v
	}
	reset := func() {
		project.metadataInputs = map[string]string{}
		for p, v := range baseInputs {
			project.metadataInputs[p] = v
		}
		project.metadataLimits = map[string]int64{}
		for p, v := range baseLimits {
			project.metadataLimits[p] = v
		}
		project.reusedPrivateArtifacts = nil
		project.candidateRefs = nil
		project.privateSourceTargets = nil
		project.rulePaths = nil
	}
	if options.Migrate == "merge" || options.Migrate == "transfer" {
		ignored, err := harnessIgnoredForSources(ctx, store, options)
		if err != nil {
			return nil, nil, nil, err
		}
		project.harnessIgnored = ignored
	}
	files, err := GenerateBaseline(*project, options, now, id, existing)
	if err != nil {
		return nil, nil, nil, err
	}
	writes, actions, err := planInitWrites(ctx, store, files, options, project)
	if err != nil {
		return nil, nil, nil, err
	}
	overlay := sourceApplicationOverlay(writes)
	if len(overlay) == 0 || options.Migrate != "merge" && options.Migrate != "transfer" {
		return files, writes, actions, nil
	}
	original := project.Facts
	projected, err := collectFactsView(ctx, project.root, options.Mode, digest, overlay)
	if err != nil {
		return nil, nil, nil, err
	}
	projected.inputs = original.inputs
	projected.inputPaths = original.inputPaths
	projected.inputProtection = original.inputProtection
	projected.inputRoot = original.inputRoot
	projected.RepositoryScope = project.Scope
	project.Facts = projected
	reset()
	files, err = GenerateBaseline(*project, options, now, id, existing)
	if err != nil {
		return nil, nil, nil, err
	}
	writes, actions, err = planInitWrites(ctx, store, files, options, project)
	if err != nil {
		return nil, nil, nil, err
	}
	if !reflect.DeepEqual(overlay, sourceApplicationOverlay(writes)) {
		return nil, nil, nil, errors.New("source application changed while projecting final facts")
	}
	return files, writes, actions, nil
}

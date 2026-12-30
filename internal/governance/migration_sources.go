package governance

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/lcgyl/tenetora/internal/textpolicy"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type SourceInventoryOptions struct {
	IncludeGlobal bool
	UserHome      string
}
type MigrationCandidate struct {
	Source                string          `json:"source"`
	Scope                 string          `json:"scope"`
	Kind                  string          `json:"kind"`
	MergeTarget           string          `json:"merge_target"`
	TransferTarget        string          `json:"transfer_target"`
	SourceSHA256          string          `json:"source_sha256,omitempty"`
	SourceBytes           int64           `json:"source_bytes"`
	SourceStatus          string          `json:"source_status"`
	Assessment            *RuleAssessment `json:"assessment,omitempty"`
	AuthorizationEligible bool            `json:"authorization_eligible"`
	relative, rootKey     string
	sourceInfo            fs.FileInfo
	body                  string
}

var unsafeSourceName = lazypattern.New(`[^A-Za-z0-9._-]+`)

func safeSourceName(value string) string {
	value = strings.Trim(unsafeSourceName.ReplaceAllString(value, "-"), "-")
	if value == "" {
		return "imported"
	}
	return value
}
func canonicalSkillName(name string) string {
	if name == "agent-harness" {
		return "tenetora"
	}
	if strings.HasPrefix(name, "agent-harness-") {
		return "tenetora-" + strings.TrimPrefix(name, "agent-harness-")
	}
	return name
}
func managedSkillName(name string) bool {
	return name == "tenetora" || name == "agent-harness" || strings.HasPrefix(name, "tenetora-") || strings.HasPrefix(name, "agent-harness-")
}
func managedCompat(text string) bool {
	return strings.Contains(text, "This repository uses `.tenetora/` as the shared AI-agent context directory.") && strings.Contains(text, "Keep this file as a thin compatibility entry.") && strings.Contains(text, "Do not duplicate stable rules here")
}

// CollectMigrationSources enumerates only explicit project surfaces. Global
// skill roots require a separately selected home and the include flag. It does
// not copy source bodies or mutate source/target/governance state.
func CollectMigrationSources(ctx context.Context, root string, options SourceInventoryOptions) ([]MigrationCandidate, error) {
	return collectMigrationSources(ctx, root, options, nil)
}
func collectMigrationSources(ctx context.Context, root string, options SourceInventoryOptions, beforeAssessment func(string) error) ([]MigrationCandidate, error) {
	result := []MigrationCandidate{}
	store, err := openClassificationRoot(root)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return nil, err
	}
	total := 0
	add := func(candidate MigrationCandidate, selected *safeio.Store, project bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(result) >= 256 {
			return errors.New("migration source inventory exceeds candidate bound")
		}
		if project && (privateToolConfig(candidate.relative) || protectedProjectPath(candidate.relative, protection.Paths)) {
			return nil
		}
		if textpolicy.Content(candidate.Source, 4096) != nil || strings.IndexFunc(candidate.Source, unicode.IsControl) >= 0 || publicFact(candidate.Source) != candidate.Source {
			return errors.New("migration source path cannot be represented safely")
		}
		candidate.rootKey = selected.Fingerprint()
		mode, inspectErr := selected.SourceKind(candidate.relative)
		if errors.Is(inspectErr, fs.ErrNotExist) {
			return nil
		}
		candidate.SourceStatus = "pointer-only-unverified"
		isRule := project && (candidate.Kind == "agent" || candidate.Kind == "local-agent" || candidate.Kind == "rule")
		if candidate.Kind == "skill" {
			if info, err := selected.StatWithinRoot(candidate.relative); err == nil && info.Mode().IsRegular() {
				candidate.sourceInfo = info
			}
		}
		if !isRule && inspectErr == nil && mode.IsRegular() {
			limit := int64(MaxRuleImportBytes)
			if candidate.Kind == "tool-config" {
				limit = 1024 * 1024
			}
			raw, readErr := selected.ReadFile(candidate.relative, limit)
			if readErr == nil {
				total += len(raw)
				if total > 8*1024*1024 {
					return errors.New("migration source inventory exceeds total byte bound")
				}
				candidate.SourceSHA256 = digest(raw)
				candidate.SourceBytes = int64(len(raw))
				candidate.SourceStatus = "ordinary-source-captured"
				if candidate.Kind == "agent" || candidate.Kind == "local-agent" || candidate.Kind == "rule" {
					candidate.body = string(raw)
				}
			}
		}
		if project && (candidate.Kind == "agent" || candidate.Kind == "local-agent" || candidate.Kind == "rule") {
			if beforeAssessment != nil {
				if err := beforeAssessment(candidate.relative); err != nil {
					return err
				}
			}
			assessment, err := AssessRuleImport(ctx, root, candidate.relative, candidate.TransferTarget)
			if err != nil {
				return err
			}
			candidate.Assessment = &assessment
			candidate.SourceSHA256 = assessment.SourceHash
			candidate.SourceBytes = assessment.SourceBytes
			candidate.body = assessment.body
			total += len(candidate.body)
			if total > 8*1024*1024 {
				return errors.New("migration source inventory exceeds final snapshot byte bound")
			}
			if assessment.SourceHash != "" {
				candidate.SourceStatus = "assessed-source"
			} else {
				candidate.SourceStatus = "blocked-source"
			}
			if candidate.Kind != "local-agent" && managedCompat(candidate.body) {
				return nil
			}
		}
		result = append(result, candidate)
		return nil
	}
	for _, item := range []struct{ relative, kind, merge, transfer string }{
		{".cursorrules", "rule", Canonical + "/rules/cursor.md", Canonical + "/rules/cursor.md"},
		{"AGENTS.md", "agent", Canonical + "/agents/generic.md", Canonical + "/agents/generic.imported.md"},
		{"AGENTS.override.md", "agent", Canonical + "/agents/generic.md", Canonical + "/agents/generic.override.imported.md"},
		{"CLAUDE.md", "agent", Canonical + "/agents/claude.md", Canonical + "/agents/claude.imported.md"},
		{"CLAUDE.local.md", "local-agent", Canonical + "/agents/claude-local.md", Canonical + "/agents/claude-local.imported.md"},
		{".claude/CLAUDE.md", "agent", Canonical + "/agents/claude.md", Canonical + "/agents/claude.imported.md"},
		{".mcp.json", "tool-config", Canonical + "/wiki/tool-config.md", Canonical + "/wiki/tool-config.imported.md"},
		{".claude/settings.json", "tool-config", Canonical + "/wiki/tool-config.md", Canonical + "/wiki/tool-config.imported.md"},
		{".codex/config.toml", "tool-config", Canonical + "/wiki/tool-config.md", Canonical + "/wiki/tool-config.imported.md"},
		{"opencode.json", "tool-config", Canonical + "/wiki/tool-config.md", Canonical + "/wiki/tool-config.imported.md"},
		{"opencode.toml", "tool-config", Canonical + "/wiki/tool-config.md", Canonical + "/wiki/tool-config.imported.md"},
	} {
		candidate := MigrationCandidate{Source: item.relative, Scope: "project", Kind: item.kind, MergeTarget: item.merge, TransferTarget: item.transfer, relative: item.relative}
		if err := add(candidate, store, true); err != nil {
			return nil, err
		}
	}
	for _, directory := range []string{".claude/rules", ".cursor/rules", ".codex/rules"} {
		entries, err := store.ReadDirBounded(ctx, directory, 256)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, errors.New("project rule source directory is unsafe or oversized")
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			kind := "rule"
			merge, transfer := "", ""
			if directory == ".codex/rules" {
				if !strings.HasSuffix(entry.Name(), ".rules") {
					continue
				}
				kind = "tool-config"
				merge = Canonical + "/wiki/tool-config.md"
				transfer = Canonical + "/wiki/tool-config.imported.md"
			} else {
				name := safeSourceName(strings.TrimSuffix(entry.Name(), path.Ext(entry.Name()))) + ".md"
				merge = Canonical + "/rules/" + name
				transfer = merge
			}
			relative := directory + "/" + entry.Name()
			if err := add(MigrationCandidate{Source: relative, Scope: "project", Kind: kind, MergeTarget: merge, TransferTarget: transfer, relative: relative}, store, true); err != nil {
				return nil, err
			}
		}
	}
	collectSkills := func(selected *safeio.Store, scope, prefix string) error {
		for _, directory := range []string{".agents/skills", ".codex/skills", ".claude/skills"} {
			entries, err := selected.ReadDirBounded(ctx, directory, 256)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return errors.New("skill pointer source directory is unsafe or oversized")
			}
			installed := map[string]bool{}
			for _, entry := range entries {
				if !entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
					continue
				}
				relative := directory + "/" + entry.Name() + "/SKILL.md"
				mode, err := selected.SourceKind(relative)
				if err != nil {
					if info, metadataErr := selected.StatWithinRoot(relative); metadataErr == nil && info.Mode().IsRegular() {
						installed[safeSourceName(entry.Name())] = true
					}
				}
				if err == nil && (mode.IsRegular() || mode&fs.ModeSymlink != 0) {
					installed[safeSourceName(entry.Name())] = true
				}
			}

			for _, entry := range entries {
				if !entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
					continue
				}
				name := safeSourceName(entry.Name())
				canonical := canonicalSkillName(name)
				if canonical != name && installed[canonical] {
					continue
				}
				relative := directory + "/" + entry.Name() + "/SKILL.md"
				display := prefix + relative
				if err := add(MigrationCandidate{Source: display, Scope: scope, Kind: "skill", MergeTarget: Canonical + "/skills/" + canonical + ".md", TransferTarget: Canonical + "/skills/" + canonical + ".md", relative: relative}, selected, scope == "project"); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := collectSkills(store, "project", ""); err != nil {
		return nil, err
	}
	if options.IncludeGlobal {
		if options.UserHome == "" {
			return nil, errors.New("global source inventory requires an explicitly selected user home")
		}
		home, err := openClassificationRoot(options.UserHome)
		if err != nil {
			return nil, err
		}
		defer home.Close()
		if err := collectSkills(home, "global", "~/"); err != nil {
			return nil, err
		}
	}
	if err := localenv.ValidateSnapshot(store, protection); err != nil {
		return nil, err
	}
	deduped := []MigrationCandidate{}
	paths := map[string]bool{}
	contents := map[string]bool{}
	rules := map[string]bool{}
	for _, candidate := range result {
		key := candidate.Kind + "\x00" + candidate.MergeTarget + "\x00" + candidate.rootKey + "\x00" + candidate.relative
		content := candidate.Kind + "\x00" + candidate.MergeTarget + "\x00" + candidate.SourceSHA256
		sameSkill := false
		if candidate.Kind == "skill" && candidate.sourceInfo != nil {
			for _, prior := range deduped {
				if prior.Kind == candidate.Kind && prior.MergeTarget == candidate.MergeTarget && prior.sourceInfo != nil && os.SameFile(prior.sourceInfo, candidate.sourceInfo) {
					sameSkill = true
					break
				}
			}
		}
		if sameSkill || paths[key] || candidate.SourceSHA256 != "" && (contents[content] || candidate.Kind == "rule" && rules[candidate.SourceSHA256]) {
			continue
		}
		paths[key] = true
		if candidate.SourceSHA256 != "" {
			contents[content] = true
			if candidate.Kind == "rule" {
				rules[candidate.SourceSHA256] = true
			}
		}
		deduped = append(deduped, candidate)
	}
	return deduped, ctx.Err()
}

func CandidateTarget(candidate MigrationCandidate, decision string, harnessIgnored bool) string {
	if candidate.Scope == "project" && candidate.Kind == "local-agent" && candidate.Source == "CLAUDE.local.md" {
		if harnessIgnored {
			return Canonical + "/agents/claude-local.md"
		}
		return Canonical + "/local/agents/claude-local.md"
	}
	if decision == "transfer" {
		return candidate.TransferTarget
	}
	return candidate.MergeTarget
}
func SkillPointer(candidate MigrationCandidate) string {
	name := canonicalSkillName(safeSourceName(path.Base(path.Dir(candidate.Source))))
	lines := []string{"# " + name, "", "Source: " + sourceCodeSpan(candidate.Source), "Scope: `" + candidate.Scope + "`", "", "This file is a lightweight pointer to an installed AI skill. Do not copy or maintain the full skill body here.", "", "Use the installed skill directly when the AI tool supports skills:", "", "```text", "use " + name, "```", ""}
	if managedSkillName(name) {
		lines = append(lines, "Read the latest runtime instructions through the shared Tenetora CLI:", "", "```bash", "tenetora skill-instructions --skill "+name, "```", "", "If this pointer and the installed skill disagree, the installed skill and CLI output are authoritative.")
	} else {
		lines = append(lines, "Read the current instructions from the source path above.", "", "Keep this harness file as an index entry only; source skill content belongs in the tool skill directory.")
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
}
func HasBlockedRuleImports(candidates []MigrationCandidate) bool {
	return slices.ContainsFunc(candidates, func(item MigrationCandidate) bool {
		return item.Assessment != nil && item.Assessment.Status == "blocked"
	})
}

func sourceCodeSpan(value string) string {
	if !strings.ContainsRune(value, '`') {
		return "`" + value + "`"
	}
	longest, current := 0, 0
	for _, r := range value {
		if r == '`' {
			current++
			if current > longest {
				longest = current
			}
		} else {
			current = 0
		}
	}
	delimiter := strings.Repeat("`", longest+1)
	return delimiter + " " + value + " " + delimiter
}

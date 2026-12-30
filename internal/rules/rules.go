// Package rules reads current project-owned context without caching or
// replacing authored policy. Missing slots remain explicit successful data.
package rules

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"unicode"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

const Format = "tenetora-go-rules-v1"
const MaxFileBytes = 1024 * 1024
const MaxTotalBytes = 4 * MaxFileBytes

var contexts = map[string][][]string{
	"default":        {{".tenetora/README.md"}, {".tenetora/rules/agent-control.md", ".tenetora/rules/project.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/task-start.md"}, {".tenetora/workflows/verification.md"}},
	"build":          {{".tenetora/rules/build-and-deps.md", ".tenetora/rules/project.md"}, {".tenetora/rules/dependency-change.md", ".tenetora/rules/project-meta.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/verification.md"}},
	"test":           {{".tenetora/rules/testing.md", ".tenetora/rules/verification-claims.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/verification.md"}, {".tenetora/guardrails/quality-gates.md"}, {".tenetora/guardrails/checks/test-framework-drift-scan.sh"}},
	"change-impact":  {{".tenetora/workflows/change-impact-preflight.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/verification.md"}},
	"planning":       {{".tenetora/workflows/end-to-end-skeleton-first.md"}, {".tenetora/templates/implementation-plan.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/verification.md"}},
	"commit":         {{".tenetora/rules/git-safety.md"}, {".tenetora/rules/security-boundary.md", ".tenetora/rules/security.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/verification.md"}, {".tenetora/guardrails/checks/secret-scan.sh"}, {".tenetora/guardrails/checks/local-path-scan.sh"}},
	"security":       {{".tenetora/rules/security-boundary.md", ".tenetora/rules/security.md"}, {".tenetora/rules/prompt-injection.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/guardrails/checks/secret-scan.sh"}, {".tenetora/guardrails/checks/local-path-scan.sh"}},
	"external-input": {{".tenetora/rules/prompt-injection.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/untrusted-input.md"}, {".tenetora/skills/prompt-guard.md"}},
	"harness":        {{".tenetora/rules/harness-governance.md", ".tenetora/rules/project.md"}, {".tenetora/rules/rule-capture.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/harness-maintenance.md", ".tenetora/workflows/task-start.md"}, {".tenetora/README.md"}},
	"docs":           {{".tenetora/docs/conventions/README.md"}, {".tenetora/wiki/project-map.md"}, {".tenetora/rules/subagent-dispatch.md"}, {".tenetora/workflows/verification.md"}},
}
var optional = map[string][]string{
	"planning":      {".tenetora/docs/architecture/overview.md", ".tenetora/docs/architecture/boundaries.md", ".tenetora/wiki/project-map.md"},
	"change-impact": {".tenetora/rules/change-impact.md", ".tenetora/docs/architecture/boundaries.md", ".tenetora/wiki/project-map.md"},
	"commit":        {".tenetora/rules/git.md", ".tenetora/rules/git-and-branch.md"},
}

type File struct {
	Path         string   `json:"path"`
	Exists       bool     `json:"exists"`
	Alternatives []string `json:"alternatives"`
	Optional     bool     `json:"optional,omitempty"`
	Bytes        *int     `json:"bytes,omitempty"`
	Content      *string  `json:"content,omitempty"`
	Contexts     []string `json:"contexts,omitempty"`
}
type Payload struct {
	Format                string   `json:"format"`
	Version               int      `json:"version"`
	Status                string   `json:"status"`
	Context               string   `json:"context"`
	Contexts              []string `json:"contexts,omitempty"`
	Files                 []File   `json:"files"`
	Missing               []string `json:"missing"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
}

func Available() []string {
	values := []string{}
	for key := range contexts {
		values = append(values, key)
	}
	slices.Sort(values)
	return values
}
func Normalize(raw string) ([]string, error) {
	result := []string{}
	for _, value := range strings.Split(raw, ",") {
		// Python lower expands dotted capital I; simple Go lowercase would
		// silently accept a context spelling that the frozen CLI rejects.
		value = strings.ToLower(strings.ReplaceAll(strings.TrimFunc(value, func(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }), "İ", "i\u0307"))
		if value == "" {
			continue
		}
		if _, ok := contexts[value]; !ok {
			return nil, errors.New("unknown rule context")
		}
		result = append(result, value)
	}
	if len(result) == 0 || len(result) > 32 {
		return nil, errors.New("at least one bounded rule context is required")
	}
	return result, nil
}
func readFile(ctx context.Context, store *safeio.Store, path string, alternatives []string, isOptional bool) (File, error) {
	value := File{Path: path, Alternatives: slices.Clone(alternatives), Optional: isOptional}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	kind, err := store.EntryKind(path)
	if errors.Is(err, fs.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if !kind.IsRegular() {
		return value, nil
	}
	raw, err := store.ReadFile(path, MaxFileBytes)
	if err != nil {
		return value, err
	}
	content := strings.ToValidUTF8(string(raw), "")
	size := len(content)
	value.Exists, value.Content, value.Bytes = true, &content, &size
	return value, nil
}
func one(ctx context.Context, store *safeio.Store, name string) ([]File, error) {
	files := []File{}
	seen := map[string]bool{}
	for _, alternatives := range contexts[name] {
		chosen := alternatives[0]
		for _, path := range alternatives {
			if _, err := store.EntryKind(path); err == nil {
				chosen = path
				break
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		}
		item, err := readFile(ctx, store, chosen, alternatives, false)
		if err != nil {
			return nil, err
		}
		files = append(files, item)
		seen[chosen] = true
	}
	for _, path := range optional[name] {
		if seen[path] {
			continue
		}
		item, err := readFile(ctx, store, path, []string{path}, true)
		if err != nil {
			return nil, err
		}
		if item.Exists {
			files = append(files, item)
		}
	}
	return files, nil
}
func Load(ctx context.Context, root string, names []string, record bool) (Payload, error) {
	value := Payload{Format: Format, Version: 1, Status: "pass", Context: strings.Join(names, ","), Files: []File{}, Missing: []string{}}
	if len(names) == 0 || len(names) > 32 {
		return value, errors.New("rule contexts are missing or exceed their bound")
	}
	for _, name := range names {
		if _, ok := contexts[name]; !ok {
			return value, errors.New("unknown rule context")
		}
	}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return value, errors.New("project governance is missing or unsafe")
	}
	positions := map[string]int{}
	missing := map[string]bool{}
	total := 0
	for _, name := range names {
		files, err := one(ctx, store, name)
		if err != nil {
			return value, err
		}
		for _, item := range files {
			_, alreadyEmitted := positions[item.Path]
			if item.Bytes != nil && (len(names) == 1 || !alreadyEmitted) {
				total += *item.Bytes
			}
			if total > MaxTotalBytes {
				return value, errors.New("rule context output exceeds its byte bound")
			}
			if !item.Exists {
				missing[item.Path] = true
			}
			if len(names) == 1 {
				value.Files = append(value.Files, item)
				continue
			}
			if index, ok := positions[item.Path]; ok {
				value.Files[index].Contexts = append(value.Files[index].Contexts, name)
			} else {
				positions[item.Path] = len(value.Files)
				item.Contexts = []string{name}
				value.Files = append(value.Files, item)
			}
		}
	}
	if len(names) == 1 {
		for _, item := range value.Files {
			if !item.Exists {
				value.Missing = append(value.Missing, item.Path)
			}
		}
	} else {
		value.Contexts = slices.Clone(names)
		for path := range missing {
			value.Missing = append(value.Missing, path)
		}
		slices.Sort(value.Missing)
	}
	if record {
		if err := stateformat.Ensure(store); err != nil {
			return value, err
		}
		found := []string{}
		for _, item := range value.Files {
			if item.Exists {
				found = append(found, item.Path)
			}
		}
		metadata, _ := json.Marshal(map[string]any{"context": value.Context, "contexts": names, "status": value.Status, "files": found, "missing": value.Missing, "source": "tenetora rules", "attribution": "component-observation-not-user-approval"})
		if _, err := history.Append(ctx, store, "rules-consumer", "", "rules-context", metadata); err != nil {
			return value, err
		}
	}
	return value, ctx.Err()
}

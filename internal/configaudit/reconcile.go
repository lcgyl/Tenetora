package configaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

var truthFiles = []string{".tenetora/README.md", ".tenetora/rules/project.md", ".tenetora/rules/build-and-deps.md", ".tenetora/rules/testing.md", ".tenetora/rules/security.md", ".tenetora/workflows/task-start.md", ".tenetora/workflows/verification.md", ".tenetora/wiki/project-map.md"}
var entrypoints = []string{"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", ".cursor/rules/agent-harness.mdc", ".claude/CLAUDE.md"}
var privateConfigs = []string{".claude/settings.local.json"}

type Entry struct {
	Path      string `json:"path"`
	Exists    bool   `json:"exists"`
	Tracked   bool   `json:"tracked"`
	Ignored   bool   `json:"ignored"`
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	Candidate string `json:"candidate"`
}

type PlanSummary struct {
	CandidateCount        int      `json:"candidate_count"`
	SkippedPrivateConfigs []string `json:"skipped_private_configs"`
}

type Plan struct {
	Version       int         `json:"version"`
	SourceOfTruth []string    `json:"source_of_truth"`
	Entries       []Entry     `json:"entries"`
	Summary       PlanSummary `json:"summary"`
}

// BuildPlan is read-only. A candidate is a proposal requiring explicit review;
// an already-routed entry does not imply that its semantic rules were reviewed.
func BuildPlan(ctx context.Context, root string) (Plan, error) {
	if !utf8.ValidString(root) {
		return Plan{}, errors.New("config reconcile project path must be valid UTF-8")
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	store, err := safeio.Open(root)
	if err != nil {
		return Plan{}, errors.New("config reconcile project root is unavailable")
	}
	defer store.Close()
	paths, err := collect(ctx, store)
	if err != nil {
		return Plan{}, err
	}
	git, err := inspectGit(ctx, store, paths)
	if err != nil {
		return Plan{}, err
	}
	return buildPlan(ctx, store, git)
}

func buildPlan(ctx context.Context, store *safeio.Store, git gitFacts) (Plan, error) {
	plan := Plan{Version: 1, SourceOfTruth: []string{}, Entries: []Entry{}, Summary: PlanSummary{SkippedPrivateConfigs: append([]string{}, privateConfigs...)}}
	for _, path := range truthFiles {
		if err := ctx.Err(); err != nil {
			return Plan{}, err
		}
		exists, err := entryExists(store, path)
		if err != nil {
			return Plan{}, err
		}
		if exists {
			plan.SourceOfTruth = append(plan.SourceOfTruth, path)
		}
	}
	agents := ""
	if raw, err := store.ReadFile("AGENTS.md", maxFileBytes); err == nil {
		agents = strings.ToValidUTF8(string(raw), "")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Plan{}, errors.New("config reconcile cannot safely inspect AGENTS.md")
	}
	for _, path := range entrypoints {
		if err := ctx.Err(); err != nil {
			return Plan{}, err
		}
		exists, err := entryExists(store, path)
		if err != nil {
			return Plan{}, err
		}
		item := Entry{Path: path, Exists: exists, Tracked: git.tracked[path], Ignored: git.ignored[path], Action: "none", Reason: "missing"}
		if exists {
			raw, err := store.ReadFile(path, maxFileBytes)
			if err != nil {
				return Plan{}, fmt.Errorf("config reconcile cannot safely inspect %s", path)
			}
			if routesToHarness(path, strings.ToValidUTF8(string(raw), ""), agents) {
				item.Reason = "already-routed"
			} else {
				item.Action, item.Reason = "write-candidate", "not-routed-to-harness"
				item.Candidate = thinAdapter(path)
				plan.Summary.CandidateCount++
			}
		}
		plan.Entries = append(plan.Entries, item)
	}
	return plan, nil
}

func routesToHarness(path, text, agents string) bool {
	routed := func(value string) bool {
		return strings.Contains(value, ".tenetora/README.md") && strings.Contains(value, ".tenetora/rules") && strings.Contains(value, ".tenetora/workflows")
	}
	return routed(text) || path != "AGENTS.md" && strings.Contains(text, "AGENTS.md") && routed(agents)
}

func thinAdapter(path string) string {
	if strings.HasSuffix(path, ".mdc") {
		return "---\ndescription: Tenetora shared project rules\nalwaysApply: true\n---\n\n# Tenetora Entry\n\nRead `.tenetora/README.md` first.\n\nProject-wide rules live under `.tenetora/rules/`, task flow under `.tenetora/workflows/`, and project context under `.tenetora/wiki/`.\n\nDo not duplicate stable rules here; update `.tenetora/` instead.\n"
	}
	return "# Agent Entry\n\nThis repository uses `.tenetora/` as the shared AI-agent context directory.\n\nBefore starting work, read:\n\n1. `.tenetora/README.md`\n2. `.tenetora/workflows/task-start.md`\n3. `.tenetora/workflows/verification.md`\n4. `.tenetora/rules/project.md`\n5. `.tenetora/wiki/project-map.md`\n\nKeep this file as a thin compatibility entry. Do not duplicate stable rules here; update `.tenetora/` instead.\n"
}

// Artifact is an owned, project-relative reconcile proposal. The CLI must
// coordinate safeio.PublishNew for these artifacts. They contain only fixed
// adapters/metadata, never copies of user entrypoint or secret bytes.
type Artifact struct {
	Path    string
	Content []byte
}

// Artifacts renders the frozen JSON/Markdown/candidate layout without writing
// anything. The last item is the plan manifest; publication/recovery remains
// the shared lifecycle coordinator's responsibility, not a new authority here.
func Artifacts(plan Plan, now time.Time) ([]Artifact, error) {
	if err := validatePlan(plan); err != nil {
		return nil, err
	}
	if now.IsZero() || now.Year() < 1970 || now.Year() > 9999 {
		return nil, errors.New("config reconcile timestamp is invalid")
	}
	id := now.Format("2006-01-02-150405")
	stem := ".tenetora/changes/" + id + "-ai-config-reconcile-plan"
	root := ".tenetora/changes/ai-config-reconcile-candidates/" + id + "/"
	result := []Artifact{}
	var markdown strings.Builder
	fmt.Fprintf(&markdown, "# %s AI Config Reconcile Plan\n\nSource of truth:\n\n", id)
	for _, path := range plan.SourceOfTruth {
		fmt.Fprintf(&markdown, "- `%s`\n", path)
	}
	markdown.WriteString("\n| Entry | Action | Reason | Candidate |\n| --- | --- | --- | --- |\n")
	for _, item := range plan.Entries {
		candidate := "-"
		if item.Action == "write-candidate" {
			parts := strings.Split(item.Path, "/")
			for i := range parts {
				parts[i] = strings.TrimLeft(parts[i], ".")
			}
			path := root + strings.Join(parts, "/")
			candidate = "`" + path + "`"
			result = append(result, Artifact{path, []byte(item.Candidate)})
		}
		fmt.Fprintf(&markdown, "| `%s` | `%s` | %s | %s |\n", item.Path, item.Action, item.Reason, candidate)
	}
	result = append(result, Artifact{stem + ".md", []byte(markdown.String())})
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return nil, err
	}
	result = append(result, Artifact{stem + ".json", append(raw, '\n')})
	return result, nil
}

func validatePlan(plan Plan) error {
	if plan.Version != 1 || len(plan.Entries) != len(entrypoints) || plan.SourceOfTruth == nil || plan.Summary.CandidateCount < 0 || len(plan.Summary.SkippedPrivateConfigs) != 1 || plan.Summary.SkippedPrivateConfigs[0] != privateConfigs[0] {
		return errors.New("invalid config reconcile plan shape")
	}
	last := -1
	for _, path := range plan.SourceOfTruth {
		found := -1
		for i, known := range truthFiles {
			if path == known {
				found = i
				break
			}
		}
		if found <= last {
			return errors.New("invalid config reconcile source-of-truth selection")
		}
		last = found
	}
	count := 0
	for i, item := range plan.Entries {
		if item.Path != entrypoints[i] {
			return errors.New("invalid config reconcile entrypoint selection")
		}
		if !item.Exists {
			if item.Action != "none" || item.Reason != "missing" || item.Candidate != "" || item.Tracked || item.Ignored {
				return errors.New("invalid config reconcile missing entry")
			}
		} else if item.Action == "write-candidate" {
			if item.Reason != "not-routed-to-harness" || item.Candidate != thinAdapter(item.Path) {
				return errors.New("invalid config reconcile candidate bytes")
			}
			count++
		} else if item.Action != "none" || item.Reason != "already-routed" || item.Candidate != "" {
			return errors.New("invalid config reconcile entry action")
		}
	}
	if count != plan.Summary.CandidateCount {
		return errors.New("invalid config reconcile candidate count")
	}
	return nil
}

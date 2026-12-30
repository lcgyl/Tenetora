// Package validation owns the read-only project validation result shared by
// validate, audit and review. It never runs project commands, adopts legacy
// Python authority, or repairs the files it observes.
package validation

import "time"

const (
	Format     = "tenetora-go-validation-v1"
	MaxEntries = 10000
	// These are the ordinary inspection budgets, not the history domain's
	// larger supported archive/retention limits. Journals are verified through
	// the authoritative retained reader; reaching an ordinary scan budget
	// does not prove that a journal is corrupt.
	MaxFileBytes  = 2 * 1024 * 1024
	MaxTotalBytes = 64 * 1024 * 1024
	MaxFindings   = 512
)

// Options fixes time-dependent state projections. The caller should pass one
// observed instant through validate/audit/review rather than re-evaluating it.
type Options struct{ Now time.Time }

// Finding deliberately contains neither file content nor raw parser errors.
// Paths are project-relative and redacted if their names carry private data.
type Finding struct {
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

type StateCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
}

type Result struct {
	Format                 string       `json:"format"`
	Action                 string       `json:"action"`
	Status                 string       `json:"status"`
	ExitCode               int          `json:"exit_code"`
	Findings               []Finding    `json:"findings"`
	FindingsTruncated      bool         `json:"findings_truncated"`
	EvidenceFiles          []string     `json:"evidence_files"`
	StateChecks            []StateCheck `json:"state_checks"`
	LegacyExecutionIgnored bool         `json:"legacy_execution_ignored"`
	// Files/Bytes count ordinary byte observations; the native journal is
	// reported separately after its domain reader verifies every physical copy.
	Files                 int      `json:"files"`
	Bytes                 int      `json:"bytes"`
	NativeHistoryEvents   int      `json:"native_history_events"`
	NativeHistoryArchives int      `json:"native_history_archives"`
	Limitations           []string `json:"limitations"`
}

// RequiredFiles retains the frozen Python full-layout contract and adds the
// native layout manifest. Return a copy so consumers cannot weaken the schema.
func RequiredFiles() []string {
	return []string{
		".tenetora/README.md", ".tenetora/agents/generic.md",
		".tenetora/rules/project.md", ".tenetora/rules/subagent-dispatch.md",
		".tenetora/workflows/task-start.md", ".tenetora/workflows/verification.md",
		".tenetora/workflows/decision-alignment.md", ".tenetora/skills/decision-interview.md",
		".tenetora/wiki/project-map.md", ".tenetora/wiki/technology.md", ".tenetora/wiki/architecture.md",
		".tenetora/docs/architecture/overview.md", ".tenetora/docs/conventions/README.md",
		".tenetora/guardrails/quality-gates.md", ".tenetora/guardrails/ci.md",
		".tenetora/guardrails/checks/run-all.sh", ".tenetora/guardrails/checks/secret-scan.sh",
		".tenetora/guardrails/checks/local-path-scan.sh", ".tenetora/guardrails/checks/stale-doc-scan.sh",
		".tenetora/state/features.json", ".tenetora/automation/worktree-verify.sh",
		".tenetora/templates/feature-design.md", ".tenetora/templates/implementation-plan.md",
		".tenetora/templates/alignment-handoff.md",
		".tenetora/templates/subagents/code-reviewer.spec.md", ".tenetora/templates/subagents/security-auditor.spec.md",
		".tenetora/templates/subagents/codebase-scout.spec.md", ".tenetora/templates/subagents/implementer.spec.md",
		".tenetora/manifest.json", "AGENTS.md",
	}
}

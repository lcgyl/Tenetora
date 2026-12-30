package governance

import (
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/localenv"
)

// Evidence preserves extraction's public schema. These are inferred facts and
// candidate commands, not observed verification or model semantic approval.
type Evidence struct {
	factCache          *factCache
	hashCacheHits      int
	hashesComputed     int
	inputs             map[string]string
	inputPaths         []string
	inputProtection    localenv.Snapshot
	inputRoot          string
	SchemaVersion      int                `json:"schema_version"`
	HashBasis          string             `json:"hash_basis"`
	Classification     string             `json:"classification"`
	RepositoryScope    string             `json:"repository_scope"`
	ScannedFiles       []string           `json:"scanned_files"`
	Technologies       []map[string]any   `json:"technologies"`
	TestFrameworks     []Framework        `json:"test_frameworks"`
	DependencyPolicies []DependencyPolicy `json:"dependency_version_policies"`
	Modules            []Module           `json:"modules"`
	Policies           []CrossPolicy      `json:"policies"`
	GuardrailRules     []map[string]any   `json:"guardrail_rules"`
	GuardrailRecipes   []map[string]any   `json:"guardrail_recipes"`
	SourceHashes       []SourceHash       `json:"source_hashes"`
	Directories        []Directory        `json:"directories"`
	Commands           []FactCommand      `json:"verification_commands"`
	RuleSources        []string           `json:"rule_sources"`
	Docs               []string           `json:"docs"`
	CIFiles            []string           `json:"ci_files"`
	Unknowns           []string           `json:"unknowns"`
	Risks              []FactIssue        `json:"risks"`
	Conflicts          []FactIssue        `json:"conflicts"`
	Units              []FactUnit         `json:"repository_units"`
}
type Framework struct {
	Ecosystem string `json:"ecosystem"`
	Framework string `json:"framework"`
	Source    string `json:"source"`
}
type DependencyPolicy struct {
	Ecosystem string `json:"ecosystem"`
	Policy    string `json:"policy"`
	Source    string `json:"source"`
}
type FactCommand struct {
	Name    string `json:"name"`
	Command string `json:"command"`
	Source  string `json:"source"`
}
type FactIssue struct {
	Source  string `json:"source"`
	Type    string `json:"type,omitempty"`
	Message string `json:"message"`
}
type SourceHash struct {
	Source     string `json:"source"`
	SourceKind string `json:"source_kind"`
	Kind       string `json:"kind"`
	Basis      string `json:"basis"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Reason     string `json:"reason"`
}
type Directory struct {
	Path   string `json:"path"`
	Source string `json:"source"`
}
type FactUnit struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"`
	Governance string `json:"governance"`
	Explicit   bool   `json:"requires_explicit_scope"`
	Basis      string `json:"basis,omitempty"`
}
type Module struct {
	Name           string   `json:"module"`
	Display        string   `json:"display"`
	Responsibility string   `json:"responsibility"`
	Areas          []string `json:"areas"`
	Technologies   []string `json:"technologies"`
	Sources        []string `json:"sources"`
	Commands       []string `json:"commands"`
	Directories    []string `json:"directories"`
}
type CrossPolicy struct {
	Type       string   `json:"type"`
	Ecosystem  string   `json:"ecosystem"`
	Framework  string   `json:"framework"`
	Scope      string   `json:"scope"`
	Confidence string   `json:"confidence"`
	Sources    []string `json:"sources"`
}

func newEvidence(classification string) Evidence {
	return Evidence{SchemaVersion: 2, HashBasis: "worktree-bytes", Classification: classification, RepositoryScope: ".", ScannedFiles: []string{}, Technologies: []map[string]any{}, TestFrameworks: []Framework{}, DependencyPolicies: []DependencyPolicy{}, Modules: []Module{}, Policies: []CrossPolicy{}, GuardrailRules: []map[string]any{}, GuardrailRecipes: []map[string]any{}, SourceHashes: []SourceHash{}, Directories: []Directory{}, Commands: []FactCommand{}, RuleSources: []string{}, Docs: []string{}, CIFiles: []string{}, Unknowns: []string{}, Risks: []FactIssue{}, Conflicts: []FactIssue{}, Units: []FactUnit{}}
}
func (e *Evidence) risk(source, kind, message string) {
	for _, item := range e.Risks {
		if item.Source == source && item.Type == kind {
			return
		}
	}
	e.Risks = append(e.Risks, FactIssue{source, kind, message})
}
func (e *Evidence) framework(ecosystem, framework, source string) {
	item := Framework{ecosystem, framework, source}
	if !slices.Contains(e.TestFrameworks, item) {
		e.TestFrameworks = append(e.TestFrameworks, item)
	}
}
func (e *Evidence) policy(ecosystem, policy, source string) {
	item := DependencyPolicy{ecosystem, policy, source}
	if !slices.Contains(e.DependencyPolicies, item) {
		e.DependencyPolicies = append(e.DependencyPolicies, item)
	}
}
func moduleFromSource(source string) string {
	if !strings.Contains(source, "/") {
		return "."
	}
	return strings.SplitN(source, "/", 2)[0]
}

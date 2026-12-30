// Package verificationplan holds the frozen change-category contract shared
// by Git guards and the later native reuse/targeted/rerun plan engine.
package verificationplan

import (
	"path"
	"strings"
)

var releasePaths = map[string]bool{".agents/plugins/marketplace.json": true, ".claude-plugin/marketplace.json": true, ".claude-plugin/plugin.json": true, ".codex-plugin/plugin.json": true, ".zcode-plugin/plugin.json": true, "tenetora.plugin.json": true}
var behaviorNames = map[string]bool{"AGENTS.md": true, "CLAUDE.md": true, "CLAUDE.local.md": true}
var buildNames = map[string]bool{"Dockerfile": true, "Makefile": true, "Pipfile": true, "Pipfile.lock": true, "package.json": true, "package-lock.json": true, "pnpm-lock.yaml": true, "poetry.lock": true, "pyproject.toml": true, "requirements.txt": true, "setup.cfg": true, "setup.py": true, "tox.ini": true, "yarn.lock": true}
var sourceSuffix = map[string]bool{".c": true, ".cc": true, ".cpp": true, ".go": true, ".java": true, ".js": true, ".jsx": true, ".kt": true, ".py": true, ".rb": true, ".rs": true, ".swift": true, ".ts": true, ".tsx": true}

func pythonSuffix(name string) string {
	index := strings.LastIndexByte(name, '.')
	if index <= 0 || index == len(name)-1 {
		return ""
	}
	return name[index:]
}

func Classify(relative string) string {
	normalized := strings.ReplaceAll(relative, "\\", "/")
	name, lower := path.Base(normalized), strings.ToLower(normalized)
	if releasePaths[lower] {
		return "release-metadata"
	}
	if strings.HasPrefix(lower, ".tenetora/state/") || strings.HasPrefix(lower, ".tenetora/changes/") {
		return "governance-state"
	}
	if strings.HasPrefix(lower, ".tenetora/") {
		return "governance-contract"
	}
	if strings.HasPrefix(strings.ToUpper(name), "CHANGELOG") || strings.Contains(lower, "release-notes") || strings.ToUpper(name) == "VERSION" {
		return "release-metadata"
	}
	if behaviorNames[name] || strings.HasPrefix(lower, "skills/") {
		return "behavior-contract"
	}
	if strings.HasPrefix(lower, "tests/") || strings.HasPrefix(name, "test_") || strings.HasSuffix(name, "_test.py") {
		return "test"
	}
	if buildNames[name] || strings.HasPrefix(lower, ".github/") || strings.HasPrefix(lower, ".gitlab/") || name == ".gitlab-ci.yml" || name == "Jenkinsfile" {
		return "build-contract"
	}
	if strings.HasPrefix(lower, "docs/") || strings.HasPrefix(strings.ToUpper(name), "README") || strings.Contains("|.md|.mdx|.rst|", "|"+strings.ToLower(pythonSuffix(name))+"|") {
		return "documentation"
	}
	if sourceSuffix[strings.ToLower(pythonSuffix(name))] {
		return "source"
	}
	return "unknown"
}

// VerificationImpact retains the baseline category names, but executable
// source cannot escape observed evidence just by living below docs/ or having
// a release-notes filename. The plan engine will use the same safety boundary.
func VerificationImpact(relative string) bool {
	name := path.Base(strings.ReplaceAll(relative, "\\", "/"))
	suffix := strings.ToLower(pythonSuffix(name))
	if sourceSuffix[suffix] || suffix == ".sh" || suffix == ".ps1" || suffix == ".cmd" || suffix == ".bat" || buildNames[name] || name == "go.mod" || name == "go.sum" {
		return true
	}
	switch Classify(relative) {
	case "documentation", "release-metadata", "governance-state":
		return false
	default:
		return true
	}
}

// GitImpact uses both sides of a tree transition. Deletion, replacement and
// executable-mode downgrades must not turn code into exempt documentation.
func GitImpact(path, oldKind, oldMode, newKind, newMode string) bool {
	return VerificationImpact(path) || oldMode == "100755" || newMode == "100755" || oldKind == "symlink" || newKind == "symlink" || oldKind == "submodule" || newKind == "submodule"
}

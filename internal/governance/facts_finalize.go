package governance

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"slices"
	"strings"
)

var longCommandParts = lazypattern.New(`[-_:./\s]+`)
var safeFactCommand = lazypattern.New(`^[A-Za-z0-9_./:-]+( [A-Za-z0-9_./:@+=,-]+)*$`)
var factCommandTest = lazypattern.New(`\b(test|pytest|vitest|jest|go test|cargo test)\b`)
var frameworkConflicts = map[string]map[string][]string{
	"javascript": {"vitest": {"jest", "mocha", "jasmine", "ava"}, "jest": {"vitest", "mocha", "jasmine", "ava"}, "mocha": {"vitest", "jest", "jasmine", "ava"}, "jasmine": {"vitest", "jest", "mocha", "ava"}, "ava": {"vitest", "jest", "mocha", "jasmine"}},
	"python":     {"pytest": {"nose", "nose2"}, "nose": {"pytest", "nose2"}, "nose2": {"pytest", "nose"}},
	"jvm":        {"testng": {"junit"}, "junit": {"testng"}},
}

func technologyArea(item map[string]any) string {
	kind, _ := item["type"].(string)
	if kind == "javascript-package" {
		name, _ := item["name"].(string)
		source, _ := item["source"].(string)
		deps, _ := item["dependencies"].([]string)
		text := strings.ToLower(source + " " + name + " " + strings.Join(deps, " "))
		for _, hint := range []string{"frontend", "web", "ui", "react", "vue", "vite", "next", "svelte", "angular"} {
			if strings.Contains(text, hint) {
				return "Frontend"
			}
		}
		return "JavaScript"
	}
	if slices.Contains([]string{"java-maven", "jvm-gradle", "go-module", "python-project", "rust-package"}, kind) {
		return "Backend"
	}
	return "Module"
}
func finalizeFacts(e *Evidence) {
	modules := map[string]*Module{}
	ensure := func(name string) *Module {
		if value := modules[name]; value != nil {
			return value
		}
		display := name
		if name == "." {
			display = "repository-root"
		}
		value := &Module{Name: name, Display: display, Areas: []string{}, Technologies: []string{}, Sources: []string{}, Commands: []string{}, Directories: []string{}}
		modules[name] = value
		return value
	}
	for _, technology := range e.Technologies {
		source, _ := technology["source"].(string)
		kind, _ := technology["type"].(string)
		module := ensure(moduleFromSource(source))
		module.Areas = append(module.Areas, technologyArea(technology))
		module.Technologies = append(module.Technologies, kind)
		module.Sources = append(module.Sources, source)
	}
	for _, command := range e.Commands {
		module := ensure(moduleFromSource(command.Source))
		if command.Command != "" {
			module.Commands = append(module.Commands, command.Command)
		}
	}
	for _, directory := range e.Directories {
		if module := modules[strings.SplitN(directory.Path, "/", 2)[0]]; module != nil {
			module.Directories = append(module.Directories, directory.Path)
		}
	}
	names := []string{}
	for name := range modules {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		module := modules[name]
		module.Areas = uniqueSorted(module.Areas)
		module.Technologies = uniqueSorted(module.Technologies)
		module.Sources = uniqueSorted(module.Sources)
		module.Commands = uniqueSorted(module.Commands)
		module.Directories = uniqueSorted(module.Directories)
		module.Responsibility = "Project module; responsibility requires source review"
		switch {
		case slices.Contains(module.Areas, "Frontend"):
			module.Responsibility = "Frontend UI or web application"
		case slices.Contains(module.Areas, "Backend"):
			module.Responsibility = "Backend service or library"
		case slices.Contains(module.Areas, "Build") || slices.Contains(module.Technologies, "jvm-gradle") || slices.Contains(module.Technologies, "java-maven"):
			module.Responsibility = "Build, runtime, or service module"
		case slices.Contains(module.Areas, "JavaScript"):
			module.Responsibility = "JavaScript package or tooling module"
		}
		e.Modules = append(e.Modules, *module)
	}
	bySource := map[string][]string{}
	byFramework := map[string][]string{}
	for _, item := range e.TestFrameworks {
		key := item.Ecosystem + "\x00" + item.Source
		bySource[key] = append(bySource[key], item.Framework)
		key = item.Ecosystem + "\x00" + item.Framework
		byFramework[key] = append(byFramework[key], item.Source)
	}
	keys := []string{}
	for key := range bySource {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		fields := strings.SplitN(key, "\x00", 2)
		frameworks := uniqueSorted(bySource[key])
		if len(frameworks) != 1 {
			continue
		}
		conflicts := frameworkConflicts[fields[0]][frameworks[0]]
		if len(conflicts) == 0 {
			continue
		}
		e.GuardrailRules = append(e.GuardrailRules, map[string]any{"type": "test-framework-drift", "ecosystem": fields[0], "source": fields[1], "framework": frameworks[0], "conflicts": conflicts})
	}
	keys = nil
	for key := range byFramework {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		sources := uniqueSorted(byFramework[key])
		moduleSet := map[string]bool{}
		for _, source := range sources {
			moduleSet[moduleFromSource(source)] = true
		}
		if len(moduleSet) < 2 {
			continue
		}
		fields := strings.SplitN(key, "\x00", 2)
		e.Policies = append(e.Policies, CrossPolicy{"cross-module-test-framework", fields[0], fields[1], "repository", "candidate", sources})
	}
	for _, policy := range e.DependencyPolicies {
		if policy.Ecosystem == "jvm" && policy.Policy == "gradle-version-catalog" {
			e.GuardrailRules = append(e.GuardrailRules, map[string]any{"type": "dependency-version-drift", "ecosystem": policy.Ecosystem, "policy": policy.Policy, "source": policy.Source})
		}
	}
	seen := map[string]bool{}
	for _, command := range e.Commands {
		lower := strings.ToLower(command.Command)
		name := strings.ToLower(command.Name)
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
		if !safeFactCommand.MatchString(command.Command) || longRunning || onlyLong {
			continue
		}
		kind := ""
		switch {
		case strings.Contains(name, "test") || factCommandTest.MatchString(lower):
			kind = "test-command"
		case strings.Contains(name, "lint") || strings.Contains(lower, "ruff") || strings.Contains(lower, "eslint"):
			kind = "lint-command"
		case strings.Contains(name, "build") || strings.Contains(lower, "compile"):
			kind = "build-command"
		case strings.Contains(name, "format") || strings.Contains(name, "fmt"):
			kind = "format-command"
		}
		if kind == "" {
			continue
		}
		key := command.Command
		if seen[key] {
			continue
		}
		seen[key] = true
		e.GuardrailRecipes = append(e.GuardrailRecipes, map[string]any{"type": kind, "status": "candidate", "source": command.Source, "command": command.Command, "applies_when": "Project evidence declares this command as a native verification path.", "failure_format": "ERROR: guardrail command failed\nFIX: run the command locally, repair the reported issue, and update harness evidence if the project intentionally changed\nSEE: .tenetora/guardrails/quality-gates.md", "see": ".tenetora/workflows/verification.md"})
	}
	for _, item := range []struct{ kind, command, see string }{{"security-secret-scan", ".tenetora/guardrails/checks/secret-scan.sh", ".tenetora/rules/security.md"}, {"local-path-scan", ".tenetora/guardrails/checks/local-path-scan.sh", ".tenetora/rules/project.md"}, {"doc-gardening", ".tenetora/guardrails/checks/stale-doc-scan.sh", ".tenetora/automation/doc-gardening.md"}} {
		e.GuardrailRecipes = append(e.GuardrailRecipes, map[string]any{"type": item.kind, "status": "generated", "source": ".tenetora baseline", "command": item.command, "applies_when": "Generated .tenetora baseline check is present.", "failure_format": "ERROR: guardrail command failed\nFIX: run the command locally, repair the reported issue, and update harness evidence if the project intentionally changed\nSEE: .tenetora/guardrails/quality-gates.md", "see": item.see})
	}
}

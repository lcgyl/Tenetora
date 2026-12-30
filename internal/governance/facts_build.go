package governance

import (
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var projectName = lazypattern.New(`(?m)^name\s*=\s*["']([^"']+)["']`)
var pyDependencies = lazypattern.New(`(?ms)^dependencies\s*=\s*\[(.*?)\]`)
var pyDependencyName = lazypattern.New(`["']([A-Za-z0-9_.-]+)[<>=!~,\w\s.*-]*["']`)
var unittestMarker = lazypattern.New(`(?m)^\s*(?:import\s+unittest(?:\s|$)|from\s+unittest(?:\.|\s)|class\s+[\p{L}\p{N}_]+\s*\([^)]*\bunittest\.TestCase\b)`)
var goModule = lazypattern.New(`(?m)^module\s+(.+)$`)
var goVersion = lazypattern.New(`(?m)^go\s+(.+)$`)
var mavenArtifact = lazypattern.New(`<artifactId>\s*([^<]+)\s*</artifactId>`)
var makeTarget = lazypattern.New(`(?m)^([A-Za-z0-9_.-]+):(?:\s|$)`)
var taskTarget = lazypattern.New(`^\s{2}([A-Za-z0-9_.-]+):(?:\s|$)`)

func matchValue(pattern *regexp.Regexp, text string) string {
	if match := pattern.FindStringSubmatch(text); len(match) > 1 {
		return publicFact(strings.TrimSpace(match[1]))
	}
	return ""
}
func uniqueSorted(items []string) []string { slices.Sort(items); return slices.Compact(items) }
func packageManager(store *safeio.Store, relative string, fields map[string]json.RawMessage) string {
	if declared := stringField(fields, "packageManager"); declared != "" {
		return publicFact(strings.SplitN(declared, "@", 2)[0])
	}
	directory := path.Dir(relative)
	for _, item := range []struct{ name, manager string }{{"pnpm-lock.yaml", "pnpm"}, {"yarn.lock", "yarn"}, {"bun.lockb", "bun"}, {"bun.lock", "bun"}, {"package-lock.json", "npm"}} {
		if _, err := store.EntryKind(path.Join(directory, item.name)); err == nil {
			return item.manager
		}
	}
	return "npm"
}
func packageScript(manager, name string) string {
	if slices.Contains([]string{"pnpm", "yarn", "bun"}, manager) {
		return manager + " " + name
	}
	return manager + " run " + name
}
func addBuildFacts(store *safeio.Store, relative, text string, texts map[string]string, e *Evidence) error {
	base := path.Base(relative)
	switch base {
	case "package.json":
		var fields map[string]json.RawMessage
		if strictjson.DecodeBounded([]byte(text), &fields, maxFactParseBytes) != nil || fields == nil {
			e.Conflicts = append(e.Conflicts, FactIssue{Source: relative, Message: "package.json parse failed or is not an object"})
			return nil
		}
		var scripts map[string]json.RawMessage
		_ = json.Unmarshal(fields["scripts"], &scripts)
		if len(scripts) > 2048 {
			return errors.New("package script inventory exceeds bound")
		}
		names := []string{}
		for name := range scripts {
			names = append(names, publicFact(name))
		}
		slices.Sort(names)
		dependencies := []string{}
		for _, key := range []string{"dependencies", "devDependencies", "peerDependencies", "optionalDependencies"} {
			var group map[string]json.RawMessage
			_ = json.Unmarshal(fields[key], &group)
			for name := range group {
				dependencies = append(dependencies, publicFact(name))
			}
		}
		dependencies = uniqueSorted(dependencies)
		manager := packageManager(store, relative, fields)
		for _, framework := range []string{"vitest", "jest", "mocha", "jasmine", "ava"} {
			for _, dependency := range dependencies {
				lower := strings.ToLower(dependency)
				if lower == framework || lower == "@types/"+framework {
					e.framework("javascript", framework, relative)
					break
				}
			}
		}
		e.Technologies = append(e.Technologies, map[string]any{"type": "javascript-package", "source": relative, "name": publicFact(rawField(fields, "name")), "package_manager": manager, "scripts": names, "dependencies": dependencies})
		for _, name := range names {
			e.command(name, packageScript(manager, name), relative)
		}
	case "pyproject.toml":
		dependencies := []string{}
		if match := pyDependencies.FindStringSubmatch(text); len(match) > 1 {
			for _, item := range pyDependencyName.FindAllStringSubmatch(match[1], -1) {
				dependencies = append(dependencies, item[1])
			}
		}
		dependencies = uniqueSorted(dependencies)
		frameworks := []string{}
		for _, framework := range []string{"pytest", "nose", "nose2"} {
			for _, dependency := range dependencies {
				if strings.EqualFold(dependency, framework) {
					frameworks = append(frameworks, framework)
					break
				}
			}
		}
		if strings.Contains(text, "[tool.pytest") && !slices.Contains(frameworks, "pytest") {
			frameworks = append(frameworks, "pytest")
		}
		testPrefix := path.Join(path.Dir(relative), "tests") + "/"
		for candidate, body := range texts {
			if strings.HasPrefix(candidate, testPrefix) && strings.HasSuffix(candidate, ".py") && unittestMarker.MatchString(body) {
				frameworks = append(frameworks, "unittest")
				break
			}
		}
		for _, framework := range frameworks {
			e.framework("python", framework, relative)
		}
		e.Technologies = append(e.Technologies, map[string]any{"type": "python-project", "source": relative, "name": matchValue(projectName.Compiled(), text), "dependencies": dependencies})
		if slices.Contains(frameworks, "pytest") {
			e.command("pytest", "python -m pytest", relative)
		} else if slices.Contains(frameworks, "unittest") {
			e.command("unittest", "python -m unittest discover -s tests", relative)
		}
		if strings.Contains(text, "[tool.ruff") || strings.Contains(text, "ruff") {
			e.command("ruff", "ruff check .", relative)
		}
	case "go.mod":
		e.Technologies = append(e.Technologies, map[string]any{"type": "go-module", "source": relative, "module": matchValue(goModule.Compiled(), text), "go_version": matchValue(goVersion.Compiled(), text)})
		e.command("go-test", "go test ./...", relative)
	case "Cargo.toml":
		e.Technologies = append(e.Technologies, map[string]any{"type": "rust-package", "source": relative, "name": matchValue(projectName.Compiled(), text)})
		e.command("cargo-test", "cargo test", relative)
	case "Makefile":
		for _, target := range commonTargets(makeTarget.FindAllStringSubmatch(text, -1)) {
			e.command("make-"+target, "make "+target, relative)
		}
	case "pom.xml", "build.gradle", "build.gradle.kts":
		lower := strings.ToLower(text)
		for _, framework := range []string{"testng", "junit"} {
			if strings.Contains(lower, framework) {
				e.framework("jvm", framework, relative)
			}
		}
		if base == "pom.xml" {
			e.Technologies = append(e.Technologies, map[string]any{"type": "java-maven", "source": relative, "name": matchValue(mavenArtifact.Compiled(), text)})
			e.command("maven-test", "mvn test", relative)
		} else {
			command := "gradle test"
			if _, err := store.EntryKind("gradlew"); err == nil {
				command = "./gradlew test"
			}
			e.Technologies = append(e.Technologies, map[string]any{"type": "jvm-gradle", "source": relative})
			e.command("gradle-test", command, relative)
		}
	case "libs.versions.toml":
		if path.Base(path.Dir(relative)) == "gradle" {
			e.policy("jvm", "gradle-version-catalog", relative)
		}
	case "justfile", "Justfile":
		for _, target := range commonTargets(makeTarget.FindAllStringSubmatch(text, -1)) {
			e.command("just-"+target, "just "+target, relative)
		}
	case "Taskfile.yml", "Taskfile.yaml":
		inTasks := false
		matches := [][]string{}
		for _, line := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n") {
			if strings.TrimRight(line, " \t\r") == "tasks:" {
				inTasks = true
				continue
			}
			if inTasks && line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
				inTasks = false
			}
			if inTasks {
				if match := taskTarget.FindStringSubmatch(line); len(match) > 1 {
					matches = append(matches, match)
				}
			}
		}
		for _, target := range commonTargets(matches) {
			e.command("task-"+target, "task "+target, relative)
		}
	}
	return nil
}
func commonTargets(matches [][]string) []string {
	result := []string{}
	for _, match := range matches {
		if len(match) > 1 && slices.Contains([]string{"build", "check", "fmt", "format", "lint", "test", "verify"}, match[1]) {
			result = append(result, match[1])
		}
	}
	return uniqueSorted(result)
}

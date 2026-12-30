package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"github.com/lcgyl/tenetora/internal/validation"
)

func (a *auditor) loadEvidence() {
	a.evidencePaths = append([]string{}, a.report.Validation.EvidenceFiles...)
	if len(a.evidencePaths) == 0 {
		a.add("missing-extraction-evidence", "")
	}
	for _, selected := range a.evidencePaths {
		if !validRelative(selected) {
			a.blocked("extraction evidence locator is not safely addressable")
			continue
		}
		if evidence := a.object(selected); evidence != nil {
			a.evidences = append(a.evidences, evidence)
		}
	}
}

var moduleNonSlug = lazypattern.New(`[^A-Za-z0-9._-]+`)

func moduleSlug(module string) string {
	value := strings.Trim(moduleNonSlug.ReplaceAllString(strings.Trim(strings.TrimSpace(module), "/"), "-"), "-")
	if value == "" {
		return "root"
	}
	return value
}

func (a *auditor) moduleEvidence(module string) map[string]any {
	index := a.object(".tenetora/state/modules/index.json")
	for _, item := range objectList(index["modules"]) {
		match := false
		for _, key := range []string{"module", "display", "slug"} {
			match = match || strings.TrimSpace(stringValue(item[key])) == strings.TrimSpace(module)
		}
		if !match {
			continue
		}
		selected := strings.TrimSpace(stringValue(item["evidence"]))
		if selected == "" {
			continue
		}
		if !validRelative(selected) {
			a.issue(Issue{"block", "control", "unsafe-module-evidence-path", ".tenetora/state/modules/index.json", "Module evidence target escapes or redirects the selected project.", "Restore a project-relative evidence locator before re-running the audit."})
			return nil
		}
		return a.object(selected)
	}
	return a.object(".tenetora/state/modules/" + moduleSlug(module) + "/evidence.json")
}

var commandNameParts = lazypattern.New(`[-_:./\s]+`)

func LongRunningCommand(command map[string]any) bool {
	for _, part := range commandNameParts.Split(pythonWhitespace(strings.ToLower(stringValue(command["name"]))), -1) {
		if slices.Contains([]string{"dev", "preview", "serve", "server", "start", "watch"}, part) {
			return true
		}
	}
	return false
}

func (a *auditor) evidenceChecks() {
	verification := a.text(".tenetora/workflows/verification.md")
	commands := []string{}
	for _, evidence := range a.evidences {
		for _, item := range objectList(evidence["verification_commands"]) {
			command, ok := item["command"].(string)
			if ok && !LongRunningCommand(item) {
				commands = append(commands, command)
			}
		}
	}
	if len(commands) == 0 {
		a.add("no-project-verification-command", "")
	} else {
		for _, command := range commands {
			if !strings.Contains(verification, command) {
				a.add("detected-command-not-documented", "")
				break
			}
		}
	}
	if len(a.evidences) > 0 {
		latest := a.evidences[len(a.evidences)-1]
		if stringValue(latest["classification"]) == "existing" && a.exists(".tenetora/wiki/project-map.md") {
			text := a.text(".tenetora/wiki/project-map.md")
			commandFound := false
			for _, command := range objectList(latest["verification_commands"]) {
				if strings.Contains(text, "`") && strings.Contains(text, stringValue(command["command"])) {
					commandFound = true
				}
			}
			if !strings.Contains(text, "## Project Summary") || !strings.Contains(text, "## Module") || !strings.Contains(text, "Source:") || !commandFound {
				a.add("weak-project-map-quality", "")
			}
		}
		for _, item := range objectList(latest["guardrail_recipes"]) {
			kind, command := strings.TrimSpace(stringValue(item["type"])), strings.TrimSpace(stringValue(item["command"]))
			if kind != "" && (!strings.Contains(a.text(".tenetora/guardrails/quality-gates.md"), kind) || command != "" && !strings.Contains(a.text(".tenetora/guardrails/quality-gates.md"), command)) {
				a.add("guardrail-recipe-not-documented", "")
				break
			}
		}
	}
	a.derivedGuardrails()
	var evidence map[string]any
	if a.options.Module != "" {
		evidence = a.moduleEvidence(a.options.Module)
		a.report.Module = &Module{Requested: a.options.Module, Found: evidence != nil, SourceHashes: len(objectList(evidence["source_hashes"])), Commands: publicCommands(objectList(evidence["verification_commands"]))}
		if evidence == nil {
			a.add("missing-module-evidence", ".tenetora/state/modules/"+moduleSlug(a.options.Module)+"/evidence.json")
		}
	} else if len(a.evidences) > 0 {
		evidence = a.evidences[len(a.evidences)-1]
	}
	a.sourceDrift(evidence)
}

func publicCommands(commands []map[string]any) []map[string]any {
	var clean func(any) any
	clean = func(value any) any {
		switch value := value.(type) {
		case string:
			if textpolicy.ContainsCredential(value) {
				return "<redacted>"
			}
			return inputguard.RedactData(value)
		case map[string]any:
			result := map[string]any{}
			for key, child := range value {
				lower := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
				publicKey := inputguard.RedactData(key)
				if strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "api_key") || strings.Contains(lower, "private_key") || lower == "authorization" {
					result[publicKey] = "<redacted>"
				} else {
					result[publicKey] = clean(child)
				}
			}
			return result
		case []any:
			result := make([]any, len(value))
			for index, child := range value {
				result[index] = clean(child)
			}
			return result
		default:
			return value
		}
	}
	result := []map[string]any{}
	for _, command := range commands {
		result = append(result, clean(command).(map[string]any))
	}
	return result
}

func (a *auditor) sourceDrift(evidence map[string]any) {
	observedBytes := int64(0)
	hashes := objectList(evidence["source_hashes"])
	if len(hashes) > validation.MaxEntries {
		a.blocked("source freshness evidence exceeds entry limit")
		return
	}
	for _, item := range hashes {
		selected, expected := strings.TrimSpace(stringValue(item["source"])), strings.TrimSpace(stringValue(item["sha256"]))
		kind := strings.TrimSpace(stringValue(item["source_kind"]))
		if kind != "" && kind != "project-source" || strings.HasPrefix(selected, ".tenetora/") || selected == "" || expected == "" {
			continue
		}
		if !validRelative(selected) {
			a.issue(Issue{"block", "control", "unsafe-evidence-source", ".tenetora/state/current-evidence.json", "Evidence source is not a project-relative safe file.", "Regenerate or repair the unsafe evidence locator; no external source was read."})
			continue
		}
		mode, err := a.store.EntryKind(selected)
		if errors.Is(err, fs.ErrNotExist) {
			a.add("missing-evidence-source", selected)
			continue
		}
		if err != nil {
			a.blocked("source freshness target is unsafe or unreadable: " + publicPath(selected))
			continue
		}
		if !mode.IsRegular() {
			continue
		}
		hashes := []string{}
		for range 2 {
			file, err := a.store.OpenReadFile(selected, validation.MaxTotalBytes)
			if err != nil {
				a.blocked("source freshness target cannot be safely read within its byte bound: " + publicPath(selected))
				break
			}
			digest := sha256.New()
			n, err := io.Copy(digest, io.LimitReader(file, validation.MaxTotalBytes+1))
			closeErr := file.Close()
			observedBytes += n
			if err != nil || closeErr != nil || n > validation.MaxTotalBytes || observedBytes > 2*validation.MaxTotalBytes {
				a.blocked("source freshness observation could not complete within its aggregate byte bound")
				break
			}
			hashes = append(hashes, hex.EncodeToString(digest.Sum(nil)))
		}
		if len(hashes) != 2 {
			continue
		}
		if hashes[0] != hashes[1] {
			a.add("transient-source-jitter", selected)
		} else if hashes[1] != expected {
			a.add("stale-extraction-evidence", selected)
		}
	}
}

// deriveChecks retains init_harness's exact evidence-derived check trigger:
// one recognized framework per ecosystem/source, or JVM version catalogs.
func deriveChecks(evidence map[string]any) (framework, dependency bool) {
	bySource := map[string]map[string]bool{}
	for _, item := range objectList(evidence["test_frameworks"]) {
		ecosystem, selected, name := strings.TrimSpace(stringValue(item["ecosystem"])), strings.TrimSpace(stringValue(item["source"])), strings.TrimSpace(stringValue(item["framework"]))
		if ecosystem == "" || selected == "" || name == "" {
			continue
		}
		key := ecosystem + "\x00" + selected
		if bySource[key] == nil {
			bySource[key] = map[string]bool{}
		}
		bySource[key][name] = true
	}
	for key, names := range bySource {
		if len(names) != 1 {
			continue
		}
		ecosystem, _, _ := strings.Cut(key, "\x00")
		for name := range names {
			framework = framework || len(frozen.FrameworkConflicts[ecosystem][name]) > 0
		}
	}
	for _, item := range objectList(evidence["dependency_version_policies"]) {
		dependency = dependency || strings.TrimSpace(stringValue(item["ecosystem"])) == "jvm" && strings.TrimSpace(stringValue(item["policy"])) == "gradle-version-catalog" && strings.TrimSpace(stringValue(item["source"])) != ""
	}
	return
}

func (a *auditor) derivedGuardrails() {
	type check struct {
		selected, display, missing string
		required                   bool
	}
	checks := []check{
		{".tenetora/guardrails/checks/test-framework-drift-scan.sh", "test framework drift", "test framework drift check", false},
		{".tenetora/guardrails/checks/dependency-version-drift-scan.sh", "dependency version drift", "dependency version drift check", false},
	}
	for _, evidence := range a.evidences {
		framework, dependency := deriveChecks(evidence)
		checks[0].required = checks[0].required || framework
		checks[1].required = checks[1].required || dependency
	}
	for _, check := range checks {
		mode, err := a.store.EntryKind(check.selected)
		if err == nil {
			if !mode.IsRegular() {
				a.blocked("evidence derived guardrail is not a regular file: " + check.selected)
				continue
			}
			if mode&0100 == 0 {
				a.add("non-executable-evidence-derived-guardrail", check.selected, check.display)
			}
			if !strings.Contains(a.text(".tenetora/guardrails/checks/run-all.sh"), path.Base(check.selected)) {
				a.add("evidence-derived-guardrail-not-wired", "", check.display, path.Base(check.selected))
			}
		} else if errors.Is(err, fs.ErrNotExist) {
			if check.required {
				a.add("missing-evidence-derived-guardrail", check.selected, check.missing, check.display)
			}
		} else {
			a.blocked("evidence derived guardrail cannot be inspected: " + check.selected)
		}
	}
}

func sortedKeys[V any](value map[string]V) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Package guardrails implements the five native project baseline checks.
// Project custom hooks run only after these checks succeed; generated legacy
// Python/shell runner files are never used as the native core implementation.
package guardrails

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const MaxFiles = 10000
const MaxFileBytes = 2 * 1024 * 1024
const MaxTotalBytes = 64 * 1024 * 1024
const MaxFindings = 512

var checkNames = []string{"secret", "local-path", "stale-doc", "test-framework", "dependency-version"}
var shared = []string{"agents", "automation", "changes", "docs", "guardrails", "rules", "skills", "templates", "wiki", "workflows"}
var excluded = map[string]bool{".git": true, ".gradle": true, ".idea": true, ".venv": true, ".vscode": true, "__pycache__": true, "build": true, "dist": true, "node_modules": true, "target": true, "venv": true}
var homePath = lazypattern.New(`(^|[^A-Za-z0-9_.-])(/Users/[^\s"']+|/home/[^\s"']+|[A-Za-z]:\\Users\\[^\s"']+)`)
var staleMarkup = lazypattern.New(`<card|</span>|</p>|h[e]rness|READ[E]ME`)
var staleLine = lazypattern.New(`(?i)^\s*(?:[-*]\s*)?(?:TODO|TBD)(?:\s*:|\s*$)`)
var staleLater = lazypattern.New(`(?i)\b(?:TODO|TBD)\b\s*(?:here|later|placeholder|待补充|待定|补充|完善)`)
var inlineVersion = lazypattern.New(`["'][A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[0-9][^"']*["']`)

type Finding struct {
	Check string `json:"check"`
	Path  string `json:"path"`
	Line  int    `json:"line"`
	Code  string `json:"code"`
}
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}
type Result struct {
	RequestedRunner   string       `json:"requested_runner,omitempty"`
	Format            string       `json:"format"`
	Action            string       `json:"action"`
	Status            string       `json:"status"`
	Runner            string       `json:"runner"`
	ExitCode          int          `json:"exit_code"`
	Checks            []Check      `json:"checks"`
	Findings          []Finding    `json:"findings"`
	FindingsTruncated bool         `json:"findings_truncated"`
	Files             int          `json:"files"`
	Bytes             int          `json:"bytes"`
	Hooks             []HookResult `json:"custom_hooks"`
}

type collector struct {
	store     *safeio.Store
	ctx       context.Context
	files     map[string][]byte
	bytes     int
	inspected map[string]bool
	visited   map[string]bool
}

func excludedPath(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if excluded[part] {
			return true
		}
	}
	for _, base := range []string{".tenetora/changes/archive", ".tenetora/.cache", ".tenetora/state", ".tenetora/runtime", ".tenetora/releases"} {
		if path == base || strings.HasPrefix(path, base+"/") {
			return true
		}
	}
	return false
}

func (c *collector) read(path string, binaryFilter bool) ([]byte, bool, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, false, err
	}
	if raw, ok := c.files[path]; ok {
		return raw, true, nil
	}
	if len(c.inspected) >= MaxFiles {
		return nil, false, errors.New("guardrail file count exceeds bound")
	}
	c.inspected[path] = true
	raw, err := c.store.ReadFile(path, MaxFileBytes)
	if err != nil {
		return nil, false, err
	}
	c.bytes += len(raw)
	if c.bytes > MaxTotalBytes {
		return nil, false, errors.New("guardrail aggregate bytes exceed bound")
	}
	end := len(raw)
	if end > 4096 {
		end = 4096
	}
	if binaryFilter && bytes.IndexByte(raw[:end], 0) >= 0 {
		return nil, false, nil
	}
	if !utf8.Valid(raw) {
		return nil, false, errors.New("guardrail text is invalid UTF-8")
	}
	c.files[path] = raw
	return raw, true, nil
}

func (c *collector) walk(directory string, visit func(string) error) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	var entries []fs.DirEntry
	var err error
	if directory == "" {
		entries, err = c.store.ReadRootDir()
	} else {
		entries, err = c.store.ReadDir(directory)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > MaxFiles {
		return errors.New("guardrail directory exceeds entry bound")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		path := entry.Name()
		if directory != "" {
			path = directory + "/" + path
		}
		if excludedPath(path) {
			continue
		}
		if !c.visited[path] {
			if len(c.visited) >= MaxFiles {
				return errors.New("guardrail traversal entry count exceeds bound")
			}
			c.visited[path] = true
		}
		if entry.IsDir() {
			kind, err := c.store.EntryKind(path)
			if err != nil || !kind.IsDir() {
				return errors.New("guardrail directory is redirected or unavailable")
			}
			if err := c.walk(path, visit); err != nil {
				return err
			}
		} else if err := visit(path); err != nil {
			return err
		}
	}
	return nil
}

func (c *collector) harness() ([]string, error) {
	entries, err := c.store.ReadDir(".tenetora")
	if err != nil {
		return nil, err
	}
	paths := []string{}
	for _, entry := range entries {
		path := ".tenetora/" + entry.Name()
		if excludedPath(path) {
			continue
		}
		if entry.IsDir() {
			continue
		}
		if _, err := c.store.EntryKind(path); err != nil {
			return nil, err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("shareable governance entry is redirected")
		}
		if excludedPath(path) {
			continue
		}
		if _, ok, err := c.read(path, false); err != nil {
			return nil, err
		} else if ok {
			paths = append(paths, path)
		}
	}
	for _, directory := range shared {
		if err := c.walk(".tenetora/"+directory, func(path string) error {
			_, ok, err := c.read(path, true)
			if ok {
				paths = append(paths, path)
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	sort.Strings(paths)
	return paths, nil
}

type driftRule struct {
	Type      string
	Source    string
	Conflicts []string
}

func relative(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\:") || !utf8.ValidString(path) {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func evidenceRules(store *safeio.Store, selected map[string]bool) ([]driftRule, error) {
	evidencePath := ""
	raw, err := store.ReadFile(".tenetora/state/current-evidence.json", strictjson.MaxBytes)
	if err == nil {
		var pointer map[string]json.RawMessage
		if err := strictjson.Decode(raw, &pointer); err != nil || pointer == nil {
			return nil, errors.New("guardrail evidence pointer is malformed")
		}
		if current, ok := pointer["current"]; ok {
			var item map[string]json.RawMessage
			if err := strictjson.Decode(current, &item); err != nil || item == nil {
				return nil, errors.New("guardrail evidence current pointer is malformed")
			}
			if value, ok := item["evidence"]; ok {
				if err := json.Unmarshal(value, &evidencePath); err != nil || !relative(evidencePath) {
					return nil, errors.New("guardrail evidence path is unsafe")
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if evidencePath != "" {
		raw, err = store.ReadFile(evidencePath, strictjson.MaxBytes)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	if evidencePath == "" || errors.Is(err, fs.ErrNotExist) {
		entries, listErr := store.ReadDir(".tenetora/changes")
		if errors.Is(listErr, fs.ErrNotExist) {
			return []driftRule{}, nil
		}
		if listErr != nil {
			return nil, listErr
		}
		candidates := []string{}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), "-extraction-evidence.json") {
				if !entry.Type().IsRegular() {
					return nil, errors.New("guardrail fallback evidence is redirected")
				}
				candidates = append(candidates, entry.Name())
			}
		}
		if len(candidates) == 0 {
			return []driftRule{}, nil
		}
		sort.Strings(candidates)
		raw, err = store.ReadFile(".tenetora/changes/"+candidates[len(candidates)-1], strictjson.MaxBytes)
		if err != nil {
			return nil, err
		}
	}
	var value map[string]json.RawMessage
	if err := strictjson.Decode(raw, &value); err != nil || value == nil {
		return nil, errors.New("guardrail extraction evidence is malformed")
	}
	encoded, ok := value["guardrail_rules"]
	if !ok {
		return []driftRule{}, nil
	}
	var rules []map[string]json.RawMessage
	if err := strictjson.Decode(encoded, &rules); err != nil || rules == nil || len(rules) > 256 {
		return nil, errors.New("guardrail evidence rules are malformed or oversized")
	}
	result := []driftRule{}
	for _, rule := range rules {
		var kind string
		if err := json.Unmarshal(rule["type"], &kind); err != nil {
			return nil, errors.New("guardrail rule type is invalid")
		}
		if kind != "test-framework-drift" && kind != "dependency-version-drift" {
			continue
		}
		if kind == "test-framework-drift" && !selected["test-framework"] || kind == "dependency-version-drift" && !selected["dependency-version"] {
			continue
		}
		var source string
		if err := json.Unmarshal(rule["source"], &source); err != nil || !relative(source) {
			return nil, errors.New("guardrail rule source is unsafe")
		}
		item := driftRule{Type: kind, Source: source}
		if kind == "test-framework-drift" {
			if err := json.Unmarshal(rule["conflicts"], &item.Conflicts); err != nil || item.Conflicts == nil || len(item.Conflicts) == 0 || len(item.Conflicts) > 128 {
				return nil, errors.New("framework drift conflicts are invalid")
			}
			for _, conflict := range item.Conflicts {
				if conflict == "" || len(conflict) > 256 || !utf8.ValidString(conflict) {
					return nil, errors.New("framework drift conflict is invalid")
				}
			}
		}
		result = append(result, item)
	}
	return result, nil
}

func publicPath(path string) string {
	if textpolicy.ContainsCredential(path) || homePath.MatchString(path) {
		return "<redacted-path>"
	}
	return path
}

func selectedChecks(only []string) (map[string]bool, error) {
	selected := map[string]bool{}
	if len(only) == 0 {
		only = checkNames
	}
	for _, name := range only {
		known := false
		for _, candidate := range checkNames {
			known = known || name == candidate
		}
		if !known {
			return nil, errors.New("unknown guardrail check selection")
		}
		selected[name] = true
	}
	return selected, nil
}

func scan(ctx context.Context, store *safeio.Store, only []string) (Result, error) {
	result := Result{Format: "tenetora-go-guardrails-v1", Action: "rules", Status: "pass", Runner: "go", Checks: []Check{}, Findings: []Finding{}, Hooks: []HookResult{}}
	selected, err := selectedChecks(only)
	if err != nil {
		return result, err
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return result, errors.New("project governance is missing or unsafe")
	}
	c := collector{store: store, ctx: ctx, files: map[string][]byte{}, inspected: map[string]bool{}, visited: map[string]bool{}}
	paths := []string{}
	if selected["secret"] || selected["local-path"] {
		paths, err = c.harness()
		if err != nil {
			return result, err
		}
	} else if selected["stale-doc"] {
		for _, directory := range []string{"docs", "wiki", "rules", "workflows"} {
			if err := c.walk(".tenetora/"+directory, func(path string) error {
				_, ok, err := c.read(path, true)
				if ok {
					paths = append(paths, path)
				}
				return err
			}); err != nil {
				return result, err
			}
		}
	}
	failed := map[string]bool{}
	add := func(check, path, code string, line int) {
		failed[check] = true
		if len(result.Findings) >= MaxFindings {
			result.FindingsTruncated = true
			return
		}
		result.Findings = append(result.Findings, Finding{Check: check, Path: publicPath(path), Line: line, Code: code})
	}
	for _, path := range paths {
		owned := strings.HasPrefix(path, ".tenetora/guardrails/checks/")
		stale := false
		for _, name := range []string{"docs", "wiki", "rules", "workflows"} {
			stale = stale || strings.HasPrefix(path, ".tenetora/"+name+"/")
		}
		for index, line := range strings.Split(string(c.files[path]), "\n") {
			if selected["secret"] && !owned && textpolicy.ContainsCredential(line) {
				add("secret", path, "possible-credential", index+1)
			}
			if selected["local-path"] && !owned && homePath.MatchString(line) {
				add("local-path", path, "local-absolute-path", index+1)
			}
			if selected["stale-doc"] && stale && (staleMarkup.MatchString(line) || staleLine.MatchString(line) || staleLater.MatchString(line)) {
				add("stale-doc", path, "stale-placeholder-or-markup", index+1)
			}
		}
	}
	rules := []driftRule{}
	if selected["test-framework"] || selected["dependency-version"] {
		rules, err = evidenceRules(store, selected)
		if err != nil {
			return result, err
		}
	}
	applicable := map[string]bool{}
	for _, rule := range rules {
		if rule.Type != "test-framework-drift" || !selected["test-framework"] {
			continue
		}
		kind, err := store.EntryKind(rule.Source)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || kind.IsDir() {
			return result, errors.New("framework drift source is unavailable or unsafe")
		}
		applicable["test-framework"] = true
		raw, _, err := c.read(rule.Source, false)
		if err != nil {
			return result, err
		}
		parts := []string{}
		for _, conflict := range rule.Conflicts {
			parts = append(parts, regexp.QuoteMeta(conflict))
		}
		pattern, err := regexp.Compile(`(?i)(^|["/@_.-])(?:` + strings.Join(parts, "|") + `)(["/@_.-]|$)`)
		if err != nil {
			return result, err
		}
		for index, line := range strings.Split(string(raw), "\n") {
			if pattern.MatchString(line) {
				add("test-framework", rule.Source, "test-framework-drift", index+1)
			}
		}
	}
	for _, rule := range rules {
		if rule.Type != "dependency-version-drift" || !selected["dependency-version"] {
			continue
		}
		kind, err := store.EntryKind(rule.Source)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || kind.IsDir() {
			return result, errors.New("dependency catalog source is unavailable or unsafe")
		}
		applicable["dependency-version"] = true
	}
	if applicable["dependency-version"] {
		if err := c.walk("", func(path string) error {
			if path != "build.gradle" && path != "build.gradle.kts" && !strings.HasSuffix(path, "/build.gradle") && !strings.HasSuffix(path, "/build.gradle.kts") {
				return nil
			}
			raw, _, err := c.read(path, false)
			if err != nil {
				return err
			}
			for index, line := range strings.Split(string(raw), "\n") {
				if inlineVersion.MatchString(line) {
					add("dependency-version", path, "inline-gradle-version", index+1)
				}
			}
			return nil
		}); err != nil {
			return result, err
		}
	}
	for _, name := range checkNames {
		if !selected[name] {
			continue
		}
		status, reason := "passed", ""
		if failed[name] {
			status = "failed"
		} else if (name == "test-framework" || name == "dependency-version") && !applicable[name] {
			status, reason = "not-applicable", "no-active-evidence-rule-or-source"
		}
		result.Checks = append(result.Checks, Check{Name: name, Status: status, Reason: reason})
	}
	result.Files, result.Bytes = len(c.files), c.bytes
	if len(result.Findings) > 0 || result.FindingsTruncated {
		result.Status, result.ExitCode = "fail", 1
	}
	return result, nil
}

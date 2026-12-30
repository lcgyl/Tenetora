package validation

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type validator struct {
	ctx     context.Context
	store   *safeio.Store
	result  Result
	files   map[string][]byte
	read    map[string]bool
	entries int
	seen    map[Finding]bool
	blocked bool
}

func (v *validator) add(code, path, message string) {
	finding := Finding{Code: code, Path: publicPath(path), Message: message}
	if v.seen[finding] {
		return
	}
	v.seen[finding] = true
	if len(v.result.Findings) >= MaxFindings {
		v.result.FindingsTruncated = true
		return
	}
	v.result.Findings = append(v.result.Findings, finding)
}

// file caches one bounded byte observation and emits no parser/OS diagnostic
// that could disclose private project content or an absolute filesystem path.
func (v *validator) file(path string, required bool) ([]byte, bool) {
	if v.read[path] {
		value, ok := v.files[path]
		return value, ok
	}
	v.read[path] = true
	if v.ctx.Err() != nil {
		return nil, false
	}
	if len(v.read) > MaxEntries {
		v.add("resource-limit", ".tenetora", "validation file count exceeds its bound")
		return nil, false
	}
	if v.result.Bytes > MaxTotalBytes {
		v.add("resource-limit", ".tenetora", "validation aggregate bytes exceed their bound")
		return nil, false
	}
	raw, err := v.store.ReadFile(path, MaxFileBytes)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return nil, false
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			v.add("missing", path, "missing required file")
		} else {
			v.add("unsafe-or-unreadable-file", path, "file is redirected, unreadable, non-regular or exceeds its bound")
		}
		return nil, false
	}
	v.result.Bytes += len(raw)
	if v.result.Bytes > MaxTotalBytes {
		v.add("resource-limit", ".tenetora", "validation aggregate bytes exceed their bound")
		return nil, false
	}
	v.result.Files++
	v.files[path] = raw
	return raw, true
}

func (v *validator) text(path string, required bool) (string, bool) {
	raw, ok := v.file(path, required)
	// Frozen validation ignores invalid UTF-8 while scanning ordinary
	// content, including binary attachments and compressed native history.
	// The cached bytes and every JSON/domain-state reader remain strict.
	return strings.ToValidUTF8(string(raw), ""), ok
}

func (v *validator) walk(directory string, depth int) {
	if v.ctx.Err() != nil {
		return
	}
	if depth > 64 {
		v.add("resource-limit", directory, "governance traversal depth exceeds its bound")
		return
	}
	entries, err := v.store.ReadDirBounded(v.ctx, directory, MaxEntries-v.entries)
	if err != nil {
		v.add("unsafe-or-unreadable-directory", directory, "governance directory is missing, redirected, unreadable or exceeds its bound")
		return
	}
	v.entries += len(entries)
	for _, entry := range entries {
		if v.ctx.Err() != nil {
			return
		}
		path := directory + "/" + entry.Name()
		mode, err := v.store.EntryKind(path)
		if err != nil {
			v.add("unsafe-governance-entry", path, "governance entry is redirected, unsupported or unavailable")
			continue
		}
		// Only the reserved ROOT cache is outside the instruction surface.
		// Its root still has to be an ordinary directory; nested caches stay in.
		if path == ".tenetora/.cache" {
			if !mode.IsDir() {
				v.add("unsafe-cache-root", path, "reserved governance cache root must be an ordinary directory")
			}
			continue
		}
		if mode.IsDir() {
			v.walk(path, depth+1)
			continue
		}
		if nativeJournalFile(path) {
			// This is deferral to a required authoritative check, not a scan
			// exemption: nativeHistory validates every archive/active/view and
			// scans the verified logical events under the domain's budget.
			continue
		}
		if raw, ok := v.file(path, true); ok {
			for _, code := range scanText(string(raw)) {
				v.add(code, path, code)
			}
		}
	}
}

func nativeJournalFile(path string) bool {
	if path == history.Directory+"/active.jsonl" || path == history.Directory+"/current.jsonl" {
		return true
	}
	archive := strings.TrimPrefix(path, history.Directory+"/archive/")
	// The journal reader, not a second filename/schema parser, decides which
	// archive names and byte formats are valid. Unknown root files remain in
	// ordinary scanning; unknown direct archive entries fail the domain read.
	return archive != path && !strings.Contains(archive, "/")
}

func safeRelative(value string) bool {
	if value == "" || !utf8.ValidString(value) || strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\:\x00") || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (v *validator) jsonFile(path string, required bool) bool {
	raw, ok := v.file(path, required)
	if !ok {
		return false
	}
	var value any
	if err := strictjson.DecodeBounded(raw, &value, MaxFileBytes); err != nil {
		v.add("invalid-json", path, "invalid JSON document")
		return false
	}
	return true
}

func (v *validator) evidence() {
	const pointerPath = ".tenetora/state/current-evidence.json"
	selected := ""
	if raw, ok := v.file(pointerPath, false); ok {
		var pointer map[string]json.RawMessage
		if strictjson.Decode(raw, &pointer) != nil || pointer == nil {
			v.add("invalid-json", pointerPath, "invalid current evidence pointer")
		} else if current, present := pointer["current"]; present && string(current) != "null" {
			var item map[string]json.RawMessage
			if strictjson.Decode(current, &item) != nil || item == nil {
				v.add("invalid-evidence-pointer", pointerPath, "current evidence pointer must be an object")
			} else if encoded, present := item["evidence"]; present {
				if json.Unmarshal(encoded, &selected) != nil || !safeRelative(selected) {
					selected = ""
					v.add("unsafe-evidence-path", pointerPath, "current evidence path must be project-relative without traversal")
				}
			}
		}
	}
	paths := []string{}
	if selected != "" {
		mode, err := v.store.EntryKind(selected)
		if err == nil && mode.IsRegular() {
			paths = append(paths, selected)
		} else if !errors.Is(err, fs.ErrNotExist) {
			v.add("unsafe-evidence-file", pointerPath, "current evidence target must be an ordinary readable file")
		}
	}
	if len(paths) == 0 {
		entries, err := v.store.ReadDirBounded(v.ctx, ".tenetora/changes", MaxEntries)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			v.add("unsafe-evidence-directory", ".tenetora/changes", "extraction evidence directory is unsafe or unreadable")
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), "-extraction-evidence.json") {
				paths = append(paths, ".tenetora/changes/"+entry.Name())
			}
		}
	}
	if len(paths) == 0 {
		v.add("missing-extraction-evidence", ".tenetora/changes", "missing extraction evidence JSON")
	}
	sort.Strings(paths)
	for _, path := range paths {
		v.result.EvidenceFiles = append(v.result.EvidenceFiles, publicPath(path))
		v.jsonFile(path, true)
	}
}

func (v *validator) contracts() {
	const ignorePath = ".tenetora/.gitignore"
	raw, _ := v.text(ignorePath, true)
	ignores := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		ignores[strings.TrimRight(strings.TrimSpace(line), "/")] = true
	}
	for _, entry := range []string{"state/alignment-session.json", "state/alignment-sessions/", "state/alignment-history/", "state/alignment-lifecycle.json", "state/.*.lock", "state/go-v1/"} {
		if !ignores[strings.TrimRight(entry, "/")] {
			v.add("alignment-runtime-state-not-ignored", ignorePath, "runtime ignore entry missing: "+entry)
		}
	}
	if !ignores["state/delegation-state.json"] {
		v.add("subagent-runtime-state-not-ignored", ignorePath, "runtime ignore entry missing: state/delegation-state.json")
	}
	if !ignores[".cache"] && !ignores[".cache/subagents"] {
		v.add("subagent-runtime-state-not-ignored", ignorePath, "runtime ignore entry missing: .cache/subagents")
	}
	const taskPath = ".tenetora/workflows/task-start.md"
	if raw, ok := v.text(taskPath, true); ok {
		for _, consume := range []struct{ text, code string }{{"decision-alignment.md", "alignment-consumption-missing"}, {"tenetora guard --action alignment", "alignment-consumption-missing"}, {"subagent-dispatch.md", "subagent-consumption-missing"}} {
			if !strings.Contains(raw, consume.text) {
				v.add(consume.code, taskPath, "task-start workflow does not consume "+consume.text)
			}
		}
	}
	if raw, ok := v.text("AGENTS.md", true); ok && !strings.Contains(raw, ".tenetora/README.md") {
		v.add("agents-entrypoint-missing", "AGENTS.md", "AGENTS.md does not point to .tenetora/README.md")
	}
	if raw, ok := v.file(".tenetora/manifest.json", true); ok {
		if _, err := governance.ParseManifest(raw); err != nil {
			v.add("invalid-governance-manifest", ".tenetora/manifest.json", "invalid native governance layout or ownership manifest")
		}
	}
	for _, path := range []string{".mcp.json", ".claude/settings.json"} {
		v.jsonFile(path, false)
	}
}

// Validate observes the explicitly selected project through confined, bounded
// I/O. Domain state is interpreted exclusively by its existing native reader.
// A pass is a structural/content observation, never semantic review or authority.
// Ordinary inspection is limited to 2 MiB/file and 64 MiB aggregate. Native
// journals use history.ReadRetained and its larger bounded retained contract;
// verified logical event content remains in the secret/stale scan. Alignment
// uses alignment.Inspect for complete existing-namespace verification. Neither
// path creates missing locks or substitutes a second native state schema.
func Validate(ctx context.Context, store *safeio.Store, options Options) (Result, error) {
	v := validator{ctx: ctx, store: store, files: map[string][]byte{}, read: map[string]bool{}, seen: map[Finding]bool{}, result: Result{Format: Format, Action: "validate", Status: "fail", ExitCode: 1, Findings: []Finding{}, EvidenceFiles: []string{}, StateChecks: []StateCheck{}, Limitations: []string{"structural-and-content-observation-only; not semantic review or execution authority", "project commands and custom hooks are not executed"}}}
	if store == nil || options.Now.IsZero() {
		return v.result, errors.New("validation requires an explicit project store and observed time")
	}
	if err := ctx.Err(); err != nil {
		return v.result, err
	}
	for _, path := range RequiredFiles() {
		v.file(path, true)
	}
	v.walk(".tenetora", 0)
	v.evidence()
	v.contracts()
	v.states(options.Now)
	if err := ctx.Err(); err != nil {
		return v.result, err
	}
	sort.Slice(v.result.Findings, func(i, j int) bool {
		left, right := v.result.Findings[i], v.result.Findings[j]
		if left.Path != right.Path {
			return left.Path < right.Path
		}
		if left.Code != right.Code {
			return left.Code < right.Code
		}
		return left.Message < right.Message
	})
	if len(v.result.Findings) == 0 && !v.result.FindingsTruncated {
		if v.blocked {
			v.result.Status, v.result.ExitCode = "blocked", 2
		} else {
			v.result.Status, v.result.ExitCode = "pass", 0
		}
	}
	return v.result, nil
}

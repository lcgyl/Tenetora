package audit

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"github.com/lcgyl/tenetora/internal/validation"
)

type auditor struct {
	ctx            context.Context
	store          *safeio.Store
	options        Options
	report         Report
	files          map[string][]byte
	read           map[string]bool
	seen           map[string]bool
	entries, bytes int
	evidencePaths  []string
	evidences      []map[string]any
}

func publicPath(value string) string {
	if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 || textpolicy.ContainsCredential(value) || hasLocalPath(value) {
		return "<redacted-path>"
	}
	return value
}

func (a *auditor) issue(value Issue) {
	value.Path = publicPath(value.Path)
	key := value.Category + "\x00" + value.Code + "\x00" + value.Path + "\x00" + value.Message
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	if len(a.report.Warnings)+len(a.report.BlockingIssues) >= validation.MaxFindings {
		a.blocked("audit findings exceed the supported inspection bound")
		return
	}
	if value.Severity == "block" {
		a.report.BlockingIssues = append(a.report.BlockingIssues, value)
	} else {
		a.report.Warnings = append(a.report.Warnings, value)
	}
}

func (a *auditor) add(code, selected string, details ...string) {
	rule, found := frozen.Rules[code]
	if !found {
		panic("unknown frozen audit rule: " + code)
	}
	if selected == "" {
		selected = rule.Path
	}
	if selected == "" {
		selected = ".tenetora"
	}
	bindings := map[string]string{}
	for _, key := range append(append([]string{}, rule.MessageParams...), rule.RecommendationParams...) {
		if _, found := bindings[key]; found {
			continue
		}
		detail := publicPath(selected)
		if len(details) > 0 {
			detail, details = details[0], details[1:]
		}
		bindings[key] = detail
	}
	render := func(template string, keys []string) string {
		values := []string{}
		for _, key := range keys {
			values = append(values, bindings[key])
		}
		return replaceDetail(template, values, publicPath(selected))
	}
	a.issue(Issue{rule.Severity, rule.Category, code, selected, render(rule.Message, rule.MessageParams), render(rule.Recommendation, rule.RecommendationParams)})
}

func (a *auditor) blocked(reason string) {
	a.report.Incomplete = true
	a.note(reason)
}

func (a *auditor) note(reason string) {
	if len(a.report.Limitations) >= validation.MaxFindings {
		const truncated = "additional inspection notes exceeded their display bound; the incomplete observation remains explicitly blocked"
		if !slices.Contains(a.report.Limitations, truncated) {
			a.report.Limitations = append(a.report.Limitations, truncated)
		}
		return
	}
	if !slices.Contains(a.report.Limitations, reason) {
		a.report.Limitations = append(a.report.Limitations, reason)
	}
}

func (a *auditor) exists(selected string) bool {
	_, err := a.store.EntryKind(selected)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		a.blocked("a selected audit entry is unsafe or unreadable: " + publicPath(selected))
	}
	return err == nil
}

func (a *auditor) file(selected string) ([]byte, bool) {
	if a.read[selected] {
		value, ok := a.files[selected]
		return value, ok
	}
	a.read[selected] = true
	if a.ctx.Err() != nil {
		return nil, false
	}
	if len(a.read) > validation.MaxEntries || a.bytes > validation.MaxTotalBytes {
		a.blocked("audit inspection file/aggregate budget reached")
		return nil, false
	}
	raw, err := a.store.ReadFile(selected, validation.MaxFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		a.blocked("a selected audit file is unsafe, unreadable or exceeds its bound: " + publicPath(selected))
		return nil, false
	}
	a.bytes += len(raw)
	if a.bytes > validation.MaxTotalBytes {
		a.blocked("audit inspection aggregate budget reached")
		return nil, false
	}
	a.files[selected] = raw
	return raw, true
}

func (a *auditor) text(selected string) string {
	raw, _ := a.file(selected)
	return strings.ToValidUTF8(string(raw), "")
}
func (a *auditor) object(selected string) map[string]any {
	raw, found := a.file(selected)
	if !found {
		return nil
	}
	var value map[string]any
	if strictjson.Decode(raw, &value) != nil || value == nil {
		return nil
	}
	return value
}

func (a *auditor) walk(selected string, depth int) {
	if depth > 64 {
		a.blocked("audit governance traversal depth reached")
		return
	}
	entries, err := a.store.ReadDirBounded(a.ctx, selected, validation.MaxEntries-a.entries)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		a.blocked("audit governance traversal is unsafe, unreadable or exceeds its bound: " + publicPath(selected))
		return
	}
	a.entries += len(entries)
	for _, entry := range entries {
		if a.ctx.Err() != nil {
			return
		}
		child := selected + "/" + entry.Name()
		mode, err := a.store.EntryKind(child)
		if err != nil {
			a.blocked("audit governance entry is unsafe: " + publicPath(child))
			continue
		}
		if child == ".tenetora/.cache" {
			continue
		}
		if mode.IsDir() {
			a.walk(child, depth+1)
			continue
		}
		a.report.CheckedFiles = append(a.report.CheckedFiles, publicPath(child))
		// Native retained history is checked by validation's authoritative domain
		// reader. Never impose the ordinary file budget on supported archives.
		if child == history.Directory+"/active.jsonl" || child == history.Directory+"/current.jsonl" || strings.HasPrefix(child, history.Directory+"/archive/") {
			continue
		}
		if _, ok := a.file(child); !ok {
			continue
		}
		text := a.text(child)
		if hasLocalPath(text) {
			a.add("local-path-in-harness", child)
		}
		if currentInstruction(child) {
			if skipsVerification(text) {
				a.add("missing-verification-gate", child)
			}
			if HasUncontrolledAction(text) {
				a.add("uncontrolled-autonomous-action", child)
			}
		}
	}
}

func currentInstruction(selected string) bool {
	return selected != ".tenetora/state/governance-trail.json" && !strings.HasPrefix(selected, ".tenetora/changes/update-candidates/") && !strings.HasPrefix(selected, ".tenetora/changes/archive/")
}

func (a *auditor) required() {
	if !a.exists(".tenetora") {
		for _, category := range []string{"stability", "reliability", "control"} {
			a.issue(Issue{"block", category, "missing-harness", ".tenetora", frozen.Rules["missing-harness"].Message, frozen.Rules["missing-harness"].Recommendation})
		}
		return
	}
	for _, category := range []string{"stability", "reliability", "control"} {
		for _, selected := range frozen.Required[category] {
			present := a.exists(selected)
			mode, kindErr := a.store.EntryKind(selected)
			if present && kindErr == nil && mode.IsRegular() {
				continue
			}
			severity := "warning"
			if slices.Contains(frozen.Critical, selected) {
				severity = "block"
			}
			rule := frozen.Rules["missing-required-file"]
			code, message := "missing-required-file", replaceDetail(rule.Message, []string{selected}, selected)
			if present && kindErr == nil {
				code, message = "required-file-not-regular", "Required harness file is not a regular file: "+selected+"."
			}
			a.issue(Issue{severity, category, code, selected, message, rule.Recommendation})
		}
	}
}

func (a *auditor) sharedValidation() {
	for _, finding := range a.report.Validation.Findings {
		switch finding.Code {
		case "secret-pattern":
			a.add("secret-in-harness", finding.Path)
		case "stale-content-pattern":
			a.add("stale-content-pattern", finding.Path)
		case "missing":
			known := false
			for _, list := range frozen.Required {
				known = known || slices.Contains(list, finding.Path)
			}
			if !known {
				a.issue(Issue{"block", "reliability", "missing-required-file", finding.Path, "Required native governance file is missing.", "Restore the missing governance file without overwriting authored rules."})
			}
		case "alignment-runtime-state-not-ignored", "subagent-runtime-state-not-ignored", "alignment-consumption-missing", "subagent-consumption-missing", "agents-entrypoint-missing", "missing-extraction-evidence":
			// Audit retains the frozen severity/category for these same contracts.
		case "invalid-json":
			if slices.Contains(a.report.Validation.EvidenceFiles, finding.Path) {
				a.add("invalid-extraction-evidence", finding.Path)
			} else {
				a.issue(Issue{"block", "reliability", finding.Code, finding.Path, finding.Message, "Inspect the invalid JSON; preserve damaged originals before explicit recovery."})
			}
		default:
			category := "control"
			if strings.Contains(finding.Code, "evidence") || strings.Contains(finding.Code, "history") {
				category = "reliability"
			}
			a.issue(Issue{"block", category, finding.Code, finding.Path, finding.Message, "Inspect the reported governance data; recover explicitly without discarding authored content or retained history."})
		}
	}
	if a.report.Validation.Status == "blocked" {
		a.blocked("shared validation has an unverified domain observation")
	}
	if a.report.Validation.FindingsTruncated {
		a.blocked("shared validation findings were truncated")
	}
}

// Audit evaluates engineering quality using one shared validation result and
// the frozen scoring contract. Callers pass one observed clock to every
// validate/audit/review consumer. A report cannot authorize agent work.
func Audit(ctx context.Context, store *safeio.Store, options Options) (Report, error) {
	a := auditor{ctx: ctx, store: store, options: options, files: map[string][]byte{}, read: map[string]bool{}, seen: map[string]bool{}, report: Report{Format: Format, Profile: "engineering", BlockingIssues: []Issue{}, Warnings: []Issue{}, Recommendations: []string{}, CheckedFiles: []string{}, Limitations: baseLimitations()}}
	if store == nil || !utf8.ValidString(store.Path()) || strings.IndexFunc(store.Path(), unicode.IsControl) >= 0 || options.Now.IsZero() || len(options.Module) > 4096 || !utf8.ValidString(options.Module) || strings.IndexFunc(options.Module, unicode.IsControl) >= 0 || textpolicy.ContainsCredential(options.Module) {
		return a.report, errors.New("audit requires a store, observed clock and bounded non-secret module selector")
	}
	if err := ctx.Err(); err != nil {
		return a.report, err
	}
	a.report.Root = store.Path()
	validated, err := validation.Validate(ctx, store, validation.Options{Now: options.Now})
	a.report.Validation = validated
	if err != nil {
		return a.report, err
	}
	a.required()
	a.walk(".tenetora", 0)
	a.sharedValidation()
	a.loadEvidence()
	a.runtime()
	a.entrypoints()
	a.knowledge()
	a.evidenceChecks()
	a.stateChecks()
	a.effectiveness()
	a.hooks()
	if err := ctx.Err(); err != nil {
		return a.report, err
	}
	sort.Strings(a.report.CheckedFiles)
	finish(&a.report)
	return a.report, nil
}

func (a *auditor) runtime() {
	if a.exists(".tenetora/README.md") && !strings.Contains(a.text(".tenetora/README.md"), "## Runtime Contract") {
		a.add("runtime-contract-missing", "")
	}
	for _, selected := range []string{".tenetora/workflows/task-start.md", ".tenetora/workflows/verification.md"} {
		if !a.exists(selected) {
			continue
		}
		text := a.text(selected)
		if !strings.Contains(text, "tenetora run-all") && !strings.Contains(text, ".tenetora/guardrails/checks/run-all.sh") {
			message := "Task start workflow does not route review, scoring, acceptance, or broad work through harness guardrails."
			if selected == ".tenetora/workflows/verification.md" {
				message = "Verification workflow does not route review, scoring, acceptance, or broad work through harness guardrails."
			}
			rule := frozen.Rules["guardrail-consumption-missing"]
			a.issue(Issue{rule.Severity, rule.Category, "guardrail-consumption-missing", selected, message, rule.Recommendation})
		}
	}
	if a.exists(".tenetora/workflows/task-start.md") {
		text := a.text(".tenetora/workflows/task-start.md")
		if !strings.Contains(text, "decision-alignment.md") || !strings.Contains(text, "tenetora guard --action alignment") {
			a.add("alignment-consumption-missing", "")
		}
	}
	if entries, err := a.store.ReadDirBounded(a.ctx, ".tenetora/changes", validation.MaxEntries); err == nil {
		count := 0
		paths := []string{}
		for _, entry := range entries {
			if entry.Type().IsRegular() && entry.Name() != "README.md" && entry.Name() != "INDEX.md" {
				count++
				paths = append(paths, ".tenetora/changes/"+entry.Name())
			}
		}
		if count > 12 {
			anchors, inspectErr := governance.VerifiedChangePublicationAnchors(a.ctx, a.store)
			if inspectErr != nil {
				a.blocked("native change publication metadata could not be authenticated; human-context counting is incomplete")
			}
			for _, anchor := range anchors {
				if slices.Contains(paths, anchor) {
					count--
				}
			}
			if count > 12 {
				a.add("changes-runtime-noise", "")
			}
		}
	}
}

func objectList(value any) []map[string]any {
	result := []map[string]any{}
	if list, ok := value.([]any); ok {
		for _, item := range list {
			if object, ok := item.(map[string]any); ok {
				result = append(result, object)
			}
		}
	}
	return result
}
func stringValue(value any) string { result, _ := value.(string); return result }

func validRelative(value string) bool {
	if value == "" || path.IsAbs(value) || strings.ContainsAny(value, "\\:\x00") || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// jsonObject is used only for non-authoritative evidence metadata. All native
// execution state is decoded by its existing domain reader, never this helper.
func jsonObject(raw []byte) map[string]any {
	var value map[string]any
	if strictjson.Decode(raw, &value) != nil {
		return nil
	}
	return value
}

func marshal(value any) []byte { raw, _ := json.Marshal(value); return raw }

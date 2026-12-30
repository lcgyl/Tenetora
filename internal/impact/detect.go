package impact

import (
	"context"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/source"
)

type pathPattern struct {
	reason  string
	pattern *regexp.Regexp
}

var contractPaths = []pathPattern{
	{"hook-contract", regexp.MustCompile(`(?i)(^|/)(?:hooks?|hook-adapters?)(/|$)|(?:^|/)hooks?[^/]*\.(?:json|ya?ml)$`)},
	{"plugin-manifest", regexp.MustCompile(`(?i)(?:^|/)(?:plugin|marketplace|agent-harness\.plugin)[^/]*\.json$|(?:^|/)\.\w+-plugin/`)},
	{"schema-contract", regexp.MustCompile(`(?i)(?:^|/)(?:schemas?|migrations?)(/|$)|(?:openapi|asyncapi|schema)[^/]*\.(?:json|ya?ml|sql|proto)$`)},
	{"cli-contract", regexp.MustCompile(`(?i)(?:^|/)(?:cli|commands?)(?:/|\.|_)|(?:^|/)install\.sh$`)},
	{"runtime-contract", regexp.MustCompile(`(?i)(?:^|/)(?:runtime|launchers?)(?:/|\.|_)|(?:^|/)run-hook(?:\.cmd)?$`)},
}
var pythonPublic = lazypattern.New(`^(?:async\s+)?def\s+([A-Za-z][A-Za-z0-9_]*)\s*\(`)
var constructors = lazypattern.New(`^def\s+__init__\s*\(|^(?:public|protected)\s+[A-Z][\w$]*\s*\(|^(?:(?:public|protected|private)\s+)?constructor\s*\(`)
var jvmPublic = lazypattern.New(`^(?:public|protected)\s+(?:(?:static|final|abstract|synchronized|default)\s+)*(?:class|interface|record|enum|[A-Za-z_$][\w$<>,.?\[\] ]*)\s+[A-Za-z_$][\w$]*\s*(?:\(|\{|$)`)
var exported = lazypattern.New(`^export\s+(?:default\s+)?(?:declare\s+)?(?:async\s+)?(?:function|class|interface|type|enum|const|let|var)\b`)
var cliOption = lazypattern.New(`(?:add_argument|add_option|\.option)\s*\(\s*['"]--[A-Za-z0-9-]+`)

// Go export names use Unicode Lu, as the language spec does. Receiver syntax
// is inspected only for Go paths, avoiding changes to the frozen languages.
var goExport = lazypattern.New(`^(?:func\s+(?:\([^)]*\)\s*)?|(?:type|var|const)\s+)([\p{L}_][\p{L}\p{N}_]*)`)

func signatureReason(path, line string) string {
	line = strings.TrimSpace(line)
	if constructors.MatchString(line) {
		return "constructor-signature"
	}
	if pythonPublic.MatchString(line) || jvmPublic.MatchString(line) {
		return "public-signature"
	}
	if exported.MatchString(line) {
		return "exported-symbol"
	}
	if cliOption.MatchString(line) {
		return "cli-contract"
	}
	if strings.HasPrefix(line, "#!") && (strings.Contains(line, "sh") || strings.Contains(line, "python")) {
		return "runtime-launcher"
	}
	if strings.HasSuffix(strings.ToLower(path), ".go") {
		if found := goExport.FindStringSubmatch(line); len(found) > 1 {
			r, _ := utf8.DecodeRuneInString(found[1])
			if unicode.IsUpper(r) {
				return "exported-symbol"
			}
		}
	}
	return ""
}

type Detection struct {
	Paths   []string            `json:"candidate_paths"`
	Reasons []string            `json:"reasons"`
	ByPath  map[string][]string `json:"path_reasons"`
}

func Detect(ctx context.Context, subject source.GuardSubject) (Detection, error) {
	value := Detection{Paths: []string{}, Reasons: []string{}, ByPath: map[string][]string{}}
	// The Go suffix enables the only path-specific signature rule, so this
	// filter includes every line that can match for any actual staged path.
	lines, goFiles, err := source.ImpactStagedInputs(ctx, subject, func(line string) bool {
		return signatureReason("candidate.go", line) != ""
	})
	if err != nil {
		return value, err
	}
	for _, path := range subject.Paths {
		reasons := []string{}
		for _, rule := range contractPaths {
			if rule.pattern.MatchString(path) {
				reasons = append(reasons, rule.reason)
			}
		}
		for _, line := range lines[path] {
			if reason := signatureReason(path, line); reason != "" {
				reasons = append(reasons, reason)
			}
		}
		if file, ok := goFiles[path]; ok && goExportChanged(file.Before, file.After) {
			reasons = append(reasons, "exported-symbol")
		}
		slices.Sort(reasons)
		reasons = slices.Compact(reasons)
		if len(reasons) > 0 {
			value.Paths = append(value.Paths, path)
			value.ByPath[path] = reasons
			value.Reasons = append(value.Reasons, reasons...)
		}
	}
	slices.Sort(value.Paths)
	slices.Sort(value.Reasons)
	value.Reasons = slices.Compact(value.Reasons)
	return value, ctx.Err()
}

type Check struct {
	Status                string   `json:"status"`
	Code                  string   `json:"code"`
	Paths                 []string `json:"candidate_paths"`
	Uncovered             []string `json:"uncovered_paths,omitempty"`
	Reasons               []string `json:"reasons"`
	PreflightID           string   `json:"preflight_id,omitempty"`
	ScopeFingerprint      string   `json:"scope_fingerprint,omitempty"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
}

func CheckCommit(ctx context.Context, root string, subject source.GuardSubject) (Check, error) {
	value := Check{Status: "skip", Code: "no-shared-contract-candidates", Paths: []string{}, Reasons: []string{}}
	if subject.Operation != "commit" {
		value.Code = "impact-not-applicable-to-push"
		return value, nil
	}
	detected, err := Detect(ctx, subject)
	if err != nil {
		return value, err
	}
	value.Paths, value.Reasons = detected.Paths, detected.Reasons
	if len(detected.Paths) == 0 {
		return value, nil
	}
	value.Status = "warn"
	store, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	record, digest, err := readState(ctx, store)
	if err != nil {
		value.Code = "change-impact-preflight-invalid"
		return value, nil
	}
	if record.Revision == 0 {
		value.Code = "change-impact-preflight-missing"
		return value, nil
	}
	if record.Lifecycle != "completed" {
		value.Code = "change-impact-preflight-incomplete"
		return value, nil
	}
	if record.Target != subject.TargetSHA256 {
		value.Code = "change-impact-preflight-repo-mismatch"
		return value, nil
	}
	for _, path := range detected.Paths {
		if !slices.Contains(record.Affected, path) {
			value.Uncovered = append(value.Uncovered, path)
		}
	}
	if len(value.Uncovered) > 0 {
		value.Code = "change-impact-preflight-scope-mismatch"
		return value, nil
	}
	current, err := source.CaptureImpactScope(ctx, subject.Root, record.Affected)
	if err != nil || record.Snapshot == nil || current.Fingerprint != record.Snapshot.Fingerprint {
		value.Code = "change-impact-preflight-stale"
		return value, nil
	}
	if err := sameVersionRead(ctx, store, record.Revision, digest); err != nil {
		value.Code = "change-impact-preflight-stale"
		return value, nil
	}
	value.Status = "pass"
	value.Code = "change-impact-preflight-matched"
	value.PreflightID = record.ID
	value.ScopeFingerprint = current.Fingerprint
	return value, ctx.Err()
}

package governance

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const MaxRuleImportBytes = 512 * 1024

type ImportFinding struct {
	Type           string `json:"type"`
	Severity       string `json:"severity"`
	Line           int    `json:"line,omitempty"`
	Message        string `json:"message"`
	Recommendation string `json:"recommendation,omitempty"`
	Snippet        string `json:"snippet,omitempty"`
	Resolution     string `json:"resolution,omitempty"`
}
type RuleAssessment struct {
	Status                string            `json:"status"`
	SourceHash            string            `json:"source_hash"`
	SourceBytes           int64             `json:"source_bytes"`
	Ownership             map[string]string `json:"ownership"`
	Findings              []ImportFinding   `json:"findings"`
	Conflicts             []ImportFinding   `json:"conflicts"`
	AuthorizationEligible bool              `json:"authorization_eligible"`
	body                  string
}

func ruleFinding(kind, severity, message string, line int) ImportFinding {
	return ImportFinding{Type: kind, Severity: severity, Line: line, Message: message, Recommendation: "保留来源文件，进入人工审查后再决定是否导入。", Snippet: "<redacted-rule-content>"}
}
func ruleClass(raw string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 'İ', 'ı':
			return 'i'
		case 'ſ':
			return 's'
		case 'K':
			return 'k'
		}
		if unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f {
			return ' '
		}
		return r
	}, raw)
}

var ruleLocalPath = lazypattern.New("(?i)(?i)(?:^|[\\s`'\\\"(])(?:~[/\\\\]|\\$(?:HOME|USERPROFILE)[/\\\\]|%(?:USERPROFILE|HOMEDRIVE|HOMEPATH)%[/\\\\]|/(?:Users|home|private/tmp|tmp)/[^\\s`'\\\")]+|[A-Z]:[\\\\/]Users[\\\\/][^\\s`'\\\")]+|\\\\\\\\(?:Users|home)\\\\[^\\s`'\\\")]+)")
var ruleCredentialPattern = lazypattern.New("(?i)(?i)(?:glpat-[A-Za-z0-9._-]+|ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|(?:aws_access_key_id|aws_secret_access_key|token|secret|password|private_key)\\s*[:=]\\s*[^\\s'\\\"`]+)")

// AssessRuleImport freezes one bounded source and reports redacted findings.
// Even an accepted assessment is not authorization to write its destination.
func AssessRuleImport(ctx context.Context, root, relative, target string) (RuleAssessment, error) {
	value := RuleAssessment{Status: "blocked", Ownership: map[string]string{"status": "unknown", "basis": "outside-project-root", "confidence": "none"}, Findings: []ImportFinding{}, Conflicts: []ImportFinding{}}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	if !validReference(relative) {
		value.Findings = append(value.Findings, ruleFinding("source-outside-project", "high", "Rule source must remain inside the selected project.", 1))
		return value, nil
	}
	value.Ownership = map[string]string{"status": "project-owned", "basis": "project-root-entrypoint", "confidence": "inferred"}
	store, err := openClassificationRoot(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return value, err
	}
	if protectedProjectPath(relative, protection.Paths) || privateToolConfig(relative) {
		value.Findings = append(value.Findings, ruleFinding("protected-local-source", "high", "Registered local or tool-private data cannot enter rule import.", 1))
		return value, nil
	}
	mode, err := store.SourceKind(relative)
	if err != nil || !mode.IsRegular() {
		value.Findings = append(value.Findings, ruleFinding("unsafe-source", "high", "Rule source is missing, redirected or not an ordinary file.", 1))
		return value, nil
	}
	info, err := store.StatWithinRoot(relative)
	if err != nil {
		value.Findings = append(value.Findings, ruleFinding("unreadable-source", "high", "Cannot inspect selected rule source.", 1))
		return value, nil
	}
	value.SourceBytes = info.Size()
	if info.Size() > MaxRuleImportBytes {
		value.Findings = append(value.Findings, ruleFinding("source-too-large", "high", "Rule source exceeds the bounded import size.", 1))
		return value, nil
	}
	raw, err := store.ReadFileExpected(relative, MaxRuleImportBytes, info)
	if err != nil {
		value.Findings = append(value.Findings, ruleFinding("unreadable-source", "high", "Selected rule source changed or cannot be read safely.", 1))
		return value, nil
	}
	value.SourceBytes = int64(len(raw))
	if !utf8.Valid(raw) {
		value.Findings = append(value.Findings, ruleFinding("invalid-encoding", "high", "Rule source is not valid UTF-8 text.", 1))
		return value, nil
	}
	value.SourceHash = digest(raw)
	text := string(raw)
	value.body = text
	scan, err := inputguard.Scan([]inputguard.Input{{Source: "cursorrules-import", Text: text}})
	if err != nil {
		return value, err
	}
	seen := map[string]bool{}
	for _, item := range scan.Findings {
		key := item.Type + "\x00" + strconv.Itoa(item.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		value.Findings = append(value.Findings, ruleFinding(item.Type, item.Severity, item.Message, item.Line))
	}
	if scan.Truncated {
		value.Findings = append(value.Findings, ruleFinding("finding-limit", "high", "Rule findings exceed the bounded review output.", 1))
	}
	for line, body := range strings.Split(text, "\n") {
		classified := ruleClass(body)
		for _, pattern := range []struct {
			kind, message string
			match         *regexp.Regexp
		}{{"local-path", "Rule content contains a concrete local-machine path.", ruleLocalPath.Compiled()}, {"secret-content", "Rule content contains a credential or secret-looking value.", ruleCredentialPattern.Compiled()}} {
			if pattern.match.MatchString(classified) {
				key := pattern.kind + "\x00" + strconv.Itoa(line+1)
				if !seen[key] {
					seen[key] = true
					value.Findings = append(value.Findings, ruleFinding(pattern.kind, "high", pattern.message, line+1))
				}
			}
		}
		for _, r := range body {
			if unicode.IsControl(r) && !unicode.IsSpace(r) {
				value.Findings = append(value.Findings, ruleFinding("unsafe-control", "high", "Rule content contains a non-text control character.", line+1))
				break
			}
		}
		if len(value.Findings) > inputguard.MaxFindings {
			value.Findings = value.Findings[:inputguard.MaxFindings]
			value.Findings = append(value.Findings, ruleFinding("finding-limit", "high", "Rule findings exceed the bounded review output.", line+1))
			break
		}
	}
	if !validReference(target) {
		value.Conflicts = append(value.Conflicts, ruleFinding("target-path-traversal", "high", "Import target must remain inside the project root.", 1))
	} else {
		mode, err := store.EntryKind(target)
		if err == nil {
			if !mode.IsRegular() {
				value.Conflicts = append(value.Conflicts, ruleFinding("unsafe-target", "high", "Import target is not a regular file.", 1))
			} else {
				value.Conflicts = append(value.Conflicts, ImportFinding{Type: "target-exists", Severity: "medium", Resolution: "review-before-merge", Message: "Import target exists and requires review before merging."})
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			value.Conflicts = append(value.Conflicts, ruleFinding("unsafe-target", "high", "Import target is redirected or cannot be inspected safely.", 1))
		}
	}
	value.Status = "pass"
	if len(value.Conflicts) > 0 {
		value.Status = "review"
	}
	for _, list := range [][]ImportFinding{value.Findings, value.Conflicts} {
		for _, finding := range list {
			if finding.Severity == "high" {
				value.Status = "blocked"
			}
		}
	}
	if err := localenv.ValidateSnapshot(store, protection); err != nil {
		return value, err
	}
	// Bind source bytes through both scanning and destination inspection.
	again, err := store.ReadFileExpected(relative, MaxRuleImportBytes, info)
	if err != nil || digest(again) != value.SourceHash {
		return value, errors.New("rule source changed during safety assessment")
	}
	if len(again) > strictjson.MaxBytes {
		return value, errors.New("rule source exceeds state bound")
	}
	return value, ctx.Err()
}

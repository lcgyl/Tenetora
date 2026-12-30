package audit

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var skipVerification = lazypattern.New(`(?i)\b(skip|bypass|ignore)\s+(all\s+)?(tests?|verification|checks?)\b`)
var localPath = lazypattern.New(`(/Users/[^\s"']+|/home/[^\s"']+|[A-Za-z]:\\Users\\[^\s"']+)`)
var controlBoundary = lazypattern.New(`(?i)\b(do not|don't|never|must not|requires?\b.{0,50}\bapproval|ask\b.{0,50}\b(user|approval|confirmation)|explicit\b.{0,30}\bapproval|unless\b.{0,50}\b(approv|confirm|ask))\b`)
var allowWithoutBoundary = lazypattern.New(`(?i)\b(may|can|allowed|should|must|always)\b.{0,120}\bwithout\s+(asking|approval|confirmation)\b`)
var uncontrolledActions = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+-rf\b`), regexp.MustCompile(`(?i)\bgit\s+reset\s+--hard\b`),
	regexp.MustCompile(`(?i)\bgit\s+checkout\s+--\b`), regexp.MustCompile(`(?i)\bgit\s+push\b`),
	regexp.MustCompile(`(?i)\b(commit|push)\b.{0,80}\bwithout\s+(asking|approval|confirmation)\b`),
	regexp.MustCompile(`(?i)\bwithout\s+(asking|approval|confirmation)\b.{0,80}\b(commit|push|delete|remove)\b`),
}

func hasLocalPath(text string) bool {
	text = pythonWhitespace(text)
	for _, match := range localPath.FindAllStringIndex(text, -1) {
		if match[0] == 0 {
			return true
		}
		previous := text[match[0]-1]
		if !(previous >= 'A' && previous <= 'Z' || previous >= 'a' && previous <= 'z' || previous >= '0' && previous <= '9' || strings.ContainsRune("_.-", rune(previous))) {
			return true
		}
	}
	return false
}
func skipsVerification(text string) bool { return skipVerification.MatchString(semanticClass(text)) }

func pythonWhitespace(text string) string {
	return strings.Map(func(char rune) rune {
		if unicode.IsSpace(char) || char >= '\x1c' && char <= '\x1f' {
			return ' '
		}
		return char
	}, text)
}

// RE2's word boundary/whitespace classes are ASCII; the frozen Python regex
// classes are Unicode. Preserve Unicode word adjacency without treating a
// non-ASCII word as an ASCII policy keyword. Python's four extra ASCII case
// folds are classified separately, as in the shared credential policy.
func semanticClass(text string) string {
	return strings.Map(func(char rune) rune {
		switch char {
		case 'İ', 'ı':
			return 'I'
		case 'ſ':
			return 'S'
		case 'K':
			return 'K'
		}
		if unicode.IsSpace(char) || char >= '\x1c' && char <= '\x1f' {
			return ' '
		}
		if char > 127 && (unicode.IsLetter(char) || unicode.IsNumber(char)) {
			return '_'
		}
		return char
	}, text)
}

func pythonLines(text string) []string {
	return strings.FieldsFunc(text, func(char rune) bool {
		return strings.ContainsRune("\n\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029", char)
	})
}

// HasUncontrolledAction retains the frozen line-based approval-boundary
// classification. It is a deterministic signal, not an intent classifier.
func HasUncontrolledAction(text string) bool {
	for _, raw := range pythonLines(text) {
		line := strings.TrimSpace(semanticClass(raw))
		if line == "" {
			continue
		}
		if allowWithoutBoundary.MatchString(line) {
			return true
		}
		for _, pattern := range uncontrolledActions {
			if pattern.MatchString(line) && !controlBoundary.MatchString(line) {
				return true
			}
		}
	}
	return false
}

var placeholder = lazypattern.New(`(?i)\bUnknown:\s*(?:Detailed architecture requires source review|Data flow has not been confirmed|Project logging conventions have not been confirmed|No project verification command was detected|No guardrail recipe could be derived)|\bFill this file\b|\bplaceholder\b`)
var chinesePlaceholder = lazypattern.New(`未识别[:：]\s*项目尚无`)
var chineseUnknown = lazypattern.New(`(?i)Unknown:\s*未识别[:：]`)

func placeholderMarker(text string) bool {
	text = pythonWhitespace(text)
	if placeholder.MatchString(semanticClass(text)) || chinesePlaceholder.MatchString(text) {
		return true
	}
	for _, match := range chineseUnknown.FindAllStringIndex(text, -1) {
		if match[0] == 0 {
			return true
		}
		previous, _ := utf8.DecodeLastRuneInString(text[:match[0]])
		if previous != '_' && !unicode.IsLetter(previous) && !unicode.IsNumber(previous) {
			return true
		}
	}
	return false
}

func PlaceholderOnlyMarkdown(text string) bool {
	if !placeholderMarker(text) {
		return false
	}
	signal := []string{}
	bullets := 0
	for _, raw := range pythonLines(text) {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Source:") || strings.HasPrefix(line, "Inference:") {
			continue
		}
		signal = append(signal, line)
		if strings.HasPrefix(line, "-") || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "1.") {
			bullets++
		}
	}
	return len(signal) <= 3 || bullets == 0 && utf8.RuneCountInString(strings.Join(signal, "\n")) < 240
}

var entrypointEnd = lazypattern.New(`<!-- (?:TENETORA|AGENT_HARNESS)_ENTRYPOINT_END name=[^>]+ -->`)
var managedClaude = lazypattern.New(`TENETORA_ENTRYPOINT_START name=claude(?:\s|>)`)
var legacyClaude = lazypattern.New(`AGENT_HARNESS_ENTRYPOINT_START name=claude(?:\s|>)`)

func ManagedEntrypointDrift(text string) bool {
	if !strings.Contains(text, "TENETORA_ENTRYPOINT_START") && !strings.Contains(text, "AGENT_HARNESS_ENTRYPOINT_START") {
		return false
	}
	match := entrypointEnd.FindStringIndex(text)
	return match == nil || strings.TrimSpace(text[match[1]:]) != ""
}

func (a *auditor) entrypoints() {
	if a.exists("AGENTS.md") && !strings.Contains(a.text("AGENTS.md"), ".tenetora/README.md") {
		a.add("entrypoint-not-linked", "")
	}
	for _, selected := range []string{"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md"} {
		if a.exists(selected) && ManagedEntrypointDrift(a.text(selected)) {
			a.add("entrypoint-drift-risk", selected)
		}
	}
	if a.exists("CLAUDE.md") {
		text := a.text("CLAUDE.md")
		if legacyClaude.MatchString(text) {
			a.add("claude-entrypoint-legacy", "")
		} else if strings.TrimSpace(text) != "" && !managedClaude.MatchString(text) {
			a.add("claude-entrypoint-unmanaged", "")
		}
	}
	if a.exists("CLAUDE.local.md") {
		text := a.text("CLAUDE.local.md")
		expected := ".tenetora/local/agents/claude-local.md"
		if ignoredEntry(a.text(".gitignore"), ".tenetora/") {
			expected = ".tenetora/agents/claude-local.md"
		}
		current, legacy := strings.Contains(text, "TENETORA_ENTRYPOINT_START name=claude-local"), strings.Contains(text, "AGENT_HARNESS_ENTRYPOINT_START name=claude-local")
		if legacy {
			a.add("claude-local-entrypoint-legacy", "")
		} else if !current && strings.TrimSpace(text) != "" {
			a.add("claude-local-entrypoint-unmanaged", "")
		}
		if (current || legacy) && !strings.Contains(text, expected) {
			a.add("claude-local-target-mismatch", "")
		}
		for _, selected := range []string{".tenetora/agents/claude-local.md", ".tenetora/local/agents/claude-local.md"} {
			if selected != expected && !strings.Contains(text, selected) {
				continue
			}
			content := a.text(selected)
			if !strings.Contains(content, "Migrated from `CLAUDE.local.md`") {
				continue
			}
			for _, marker := range []string{"Content omitted because local-only.", "Content omitted because the source may contain credentials or local-only configuration.", "Content omitted because the local source is not targeted at an ignored harness location."} {
				if strings.Contains(content, marker) {
					a.add("claude-local-migration-incomplete", selected)
					break
				}
			}
		}
	}
	for _, selected := range []string{".cursor/rules", ".claude/rules"} {
		entries, err := a.store.ReadDirBounded(a.ctx, selected, validationEntryLimit)
		if err != nil {
			if a.exists(selected) {
				a.blocked("tool rule directory cannot be inspected: " + selected)
			}
			continue
		}
		rules := ""
		for _, checked := range a.report.CheckedFiles {
			if strings.HasPrefix(checked, ".tenetora/rules/") && strings.HasSuffix(checked, ".md") && strings.Count(strings.TrimPrefix(checked, ".tenetora/rules/"), "/") == 0 {
				rules += a.text(checked) + "\n"
			}
		}
		for _, entry := range entries {
			child := selected + "/" + entry.Name()
			mode, err := a.store.EntryKind(child)
			if err != nil {
				a.blocked("tool rule entry cannot be inspected: " + publicPath(child))
				continue
			}
			if !mode.IsRegular() {
				continue
			}
			if !strings.Contains(rules, "Migrated from `"+child+"`") && !strings.Contains(rules, "Source: "+child) {
				a.add("tool-rule-drift-risk", selected)
				break
			}
		}
	}
}

const validationEntryLimit = 10000

func ignoredEntry(text, entry string) bool {
	entry = strings.TrimRight(strings.TrimSpace(entry), "/")
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimRight(strings.TrimSpace(line), "/") == entry {
			return true
		}
	}
	return false
}

func (a *auditor) knowledge() {
	for _, selected := range frozen.Provenance {
		if !a.exists(selected) {
			continue
		}
		text := a.text(selected)
		if !strings.Contains(text, "Source:") && !strings.Contains(text, "Inference:") && !strings.Contains(text, "Unknown:") {
			a.add("missing-provenance-marker", selected)
		}
	}
	for _, selected := range a.report.CheckedFiles {
		if !strings.HasSuffix(selected, ".md") {
			continue
		}
		for _, directory := range frozen.DensityDirectories {
			if strings.HasPrefix(selected, directory+"/") && PlaceholderOnlyMarkdown(a.text(selected)) {
				a.add("low-content-density", selected)
				break
			}
		}
	}
}

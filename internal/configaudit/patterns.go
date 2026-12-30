package configaudit

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var secretPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"gitlab-token", regexp.MustCompile(`glpat-[A-Za-z0-9._-]+`)},
	{"github-token", regexp.MustCompile(`(ghp|github_pat)_[A-Za-z0-9_]+`)},
	{"private-key", regexp.MustCompile(`BEGIN [A-Z ]*PRIVATE KEY`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)},
}

var tokenAssignment = lazypattern.New(`(?i)\b[A-Z0-9_]*(TOKEN|SECRET|PASSWORD)\b\s*[:=]\s*['"]?[^'"\s${}]+`)

// Keep the frozen config-audit pattern distinct from the general metadata
// policy. In particular, this legacy pattern's escaped character class and
// doubled Windows separators are part of its observed matching contract.
var localPath = lazypattern.New(`(/Users/[^\\s"']+|/home/[^\\s"']+|[A-Za-z]:\\\\Users\\\\[^\\s"']+)`)
var broadPermission = lazypattern.New(`(git reset:\*|git checkout:\*|Bash\(git:\*\)|rm -rf|Bash\(rm:\*\))`)

// ScanText returns sorted, unique frozen finding labels without including any
// matched bytes. Input size is bounded by Audit before this classifier runs.
func ScanText(text string) []string {
	findings := []string{}
	for _, item := range secretPatterns {
		if item.pattern.MatchString(text) {
			findings = append(findings, item.name)
		}
	}
	if hasAssignment(text) {
		findings = append(findings, "token-assignment")
	}
	if localPath.MatchString(text) {
		findings = append(findings, "local-absolute-path")
	}
	if broadPermission.MatchString(text) {
		findings = append(findings, "broad-or-destructive-permission")
	}
	slices.Sort(findings)
	return findings
}

func hasAssignment(text string) bool {
	// Python re.I adds these four characters to the ASCII alphabet; its
	// whitespace and word boundaries are Unicode-aware, unlike RE2's \s/\b.
	classified := strings.Map(func(char rune) rune {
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
		return char
	}, text)
	for _, match := range tokenAssignment.FindAllStringIndex(classified, -1) {
		if match[0] > 0 {
			previous, _ := utf8.DecodeLastRuneInString(classified[:match[0]])
			if unicode.IsLetter(previous) || unicode.IsNumber(previous) || previous == '_' {
				continue
			}
		}
		return true
	}
	return false
}

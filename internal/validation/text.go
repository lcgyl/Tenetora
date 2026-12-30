package validation

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/textpolicy"
)

var jwt = lazypattern.New(`(?i)eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
var staleMarkup = lazypattern.New(`<card|</span>|</p>|h[e]rness|READ[E]ME`)
var staleLater = lazypattern.New(`(?i)(?:TODO|TBD)\s*(?:here|later|placeholder|待补充|待定|补充|完善)`)
var privatePath = lazypattern.New(`(?i)(^|[^A-Za-z0-9:/])(/Users/|/home/|/root/|/private/|[A-Za-z]:[\\/])`)

// Python's frozen regexes include Unicode whitespace plus four information
// separators; preserve that classification when running the RE2 patterns.
func pythonWhitespace(value string) string {
	return strings.Map(func(char rune) rune {
		if unicode.IsSpace(char) || char >= '\x1c' && char <= '\x1f' {
			return ' '
		}
		return char
	}, value)
}

func stale(value string) bool {
	if staleMarkup.MatchString(value) || placeholderPhrase(pythonWhitespace(value)) {
		return true
	}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(pythonWhitespace(line))
		if strings.HasPrefix(line, "-") || strings.HasPrefix(line, "*") {
			line = strings.TrimSpace(line[1:])
		}
		for _, marker := range []string{"TODO", "TBD"} {
			if len(line) >= len(marker) && strings.EqualFold(line[:len(marker)], marker) {
				tail := strings.TrimSpace(line[len(marker):])
				if tail == "" || strings.HasPrefix(tail, ":") {
					return true
				}
			}
		}
	}
	return false
}

// RE2's word boundaries are ASCII-only; the frozen Python \b is Unicode.
// In particular an immediately adjacent Chinese word is not a boundary.
func pythonWord(value rune) bool {
	return value == '_' || unicode.IsLetter(value) || unicode.IsNumber(value)
}

func placeholderPhrase(value string) bool {
	for _, match := range staleLater.FindAllStringIndex(value, -1) {
		start := match[0]
		end := start + 3
		if strings.HasPrefix(strings.ToUpper(value[start:match[1]]), "TODO") {
			end++
		}
		if start > 0 {
			previous, _ := utf8.DecodeLastRuneInString(value[:start])
			if pythonWord(previous) {
				continue
			}
		}
		if end < len(value) {
			next, _ := utf8.DecodeRuneInString(value[end:])
			if pythonWord(next) {
				continue
			}
		}
		return true
	}
	return false
}

func scanText(value string) []string {
	value = strings.ToValidUTF8(value, "")
	findings := []string{}
	if containsSecret(value) {
		findings = append(findings, "secret-pattern")
	}
	if stale(value) {
		findings = append(findings, "stale-content-pattern")
	}
	return findings
}

func containsSecret(value string) bool {
	// Python re.I includes these four non-ASCII characters in [A-Za-z].
	// The shared general-credential policy already preserves that class;
	// apply it independently to validation's additional frozen JWT pattern.
	classified := strings.Map(func(char rune) rune {
		switch char {
		case 'İ', 'ı':
			return 'I'
		case 'ſ':
			return 'S'
		case 'K':
			return 'K'
		}
		return char
	}, value)
	return textpolicy.ContainsCredential(value) || jwt.MatchString(classified)
}

func publicPath(value string) string {
	if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 || containsSecret(value) || privatePath.MatchString(value) {
		return "<redacted-path>"
	}
	return value
}

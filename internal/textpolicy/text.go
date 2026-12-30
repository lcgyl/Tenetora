// Package textpolicy validates bounded public metadata before it enters state.
// It is not an external-input semantic guard or a cryptographic secret detector.
package textpolicy

import (
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var localPath = lazypattern.New(`(^|[^A-Za-z0-9:/])(/Users/|/home/|/root/|/private/|[A-Za-z]:[\\/])`)
var credentialPattern = lazypattern.New(`(?i)(gtr1_[A-Za-z0-9_-]{43,}|glpat-[A-Za-z0-9._-]+|ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]{16,}|-{0,5}BEGIN [A-Z ]*PRIVATE KEY-{0,5}|\b[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PRIVATE_KEY|ACCESS_KEY)\b\s*[:=]\s*['"]?[^'"\s${}]+)`)
var stagedCredentialPattern = lazypattern.New(`(?i)(gtr1_[A-Za-z0-9_-]{43,}|glpat-[A-Za-z0-9._-]{16,}|ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b[A-Z0-9_]*(TOKEN|SECRET|PASSWORD)\b\s*[:=]\s*['"]?[A-Za-z0-9+/._=-]{16,})`)

// The frozen Python re.I/whitespace classes differ from RE2. Map all four
// extra ASCII-range fold characters and all Python whitespace on a copy.
// Mapping long-s/Kelvin also keeps RE2's ASCII word boundary from dropping a
// credential label that begins with either character. Original bytes remain
// unchanged for source fingerprints, output redaction and stored evidence.
func credentialClass(value string) string {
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
		return char
	}, value)
}

// ContainsHighConfidenceCredential preserves the frozen added-staged-line
// thresholds. It must not be replaced by the stricter project-content policy.
func ContainsHighConfidenceCredential(value string) bool {
	value = credentialClass(value)
	return stagedCredentialPattern.MatchString(value) || stagedCredentialPattern.MatchString(strings.Join(strings.Fields(value), " "))
}

// ContainsCredential is the frozen general project-content pattern, including
// Unicode whitespace classification. It is distinct from the staged-content
// high-confidence policy and does not add a JWT-only rule.
func ContainsCredential(value string) bool {
	value = credentialClass(value)
	return credentialPattern.MatchString(value) || credentialPattern.MatchString(strings.Join(strings.Fields(value), " "))
}

func Safe(value string, maxBytes int) (string, error) {
	if err := Content(value, maxBytes); err != nil {
		return "", err
	}
	clean := strings.Join(strings.Fields(value), " ")
	if clean == "" || localPath.MatchString(clean) || credentialPattern.MatchString(clean) {
		return "", errors.New("metadata is empty or contains a local path or credential")
	}
	return clean, nil
}

// Content preserves multiline reports/contracts while validating their bytes.
func Content(value string, maxBytes int) error {
	if maxBytes <= 0 || len(value) > maxBytes || !utf8.ValidString(value) {
		return errors.New("metadata text is invalid UTF-8 or exceeds its bound")
	}
	for _, char := range value {
		if unicode.IsControl(char) && !unicode.IsSpace(char) {
			return errors.New("metadata text contains control characters")
		}
	}
	// RE2's \s is ASCII-only. Check a classification copy with Unicode
	// whitespace collapsed, while returning/persisting the original content.
	if ContainsCredential(value) {
		return errors.New("metadata contains a credential")
	}
	return nil
}

func Opaque(value string, pattern *regexp.Regexp) bool {
	clean, err := Safe(value, 4096)
	return err == nil && clean == value && pattern.MatchString(value)
}

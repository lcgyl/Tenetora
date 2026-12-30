package commitguard

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/textpolicy"
)

var conventional = lazypattern.New(`(?i)^(feat|fix|docs|refactor|test|build|ci|chore|perf|style|revert)(\([^)]+\))?!?:\s+\S.{7,}$`)
var generic = lazypattern.New(`(?i)^(update|updates|change|changes|fix|fixed|misc|wip|提交|更新|修改|调整|修复)(\s+.*)?$`)
var cjk = lazypattern.New(`[\x{3400}-\x{4dbf}\x{4e00}-\x{9fff}]`)
var messageHome = lazypattern.New(`(^|[^A-Za-z0-9_.-])(/Users/[^\s"']+|/home/[^\s"']+|[A-Za-z]:\\Users\\[^\s"']+)`)
var sections = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"background", regexp.MustCompile(`(?im)^\s*(#{1,3}\s*)?(background|context|why|背景|上下文|原因)\s*[:：]`)},
	{"changes", regexp.MustCompile(`(?im)^\s*(#{1,3}\s*)?(changes?|implementation|变更|修改内容|实现)\s*[:：]`)},
	{"verification", regexp.MustCompile(`(?im)^\s*(#{1,3}\s*)?(verification|tests?|验证|测试)\s*[:：]`)},
	{"risks", regexp.MustCompile(`(?im)^\s*(#{1,3}\s*)?(risks?(/compatibility)?|compatibility|风险(/兼容性)?|兼容性)\s*[:：]`)},
}

func pythonSpace(char rune) bool { return unicode.IsSpace(char) || char >= '\x1c' && char <= '\x1f' }

func messageClass(value string) string {
	return strings.Map(func(char rune) rune {
		switch char {
		case 'İ', 'ı':
			return 'I'
		case 'ſ':
			return 'S'
		case 'K':
			return 'K'
		}
		if pythonSpace(char) && char != '\n' {
			return ' '
		}
		return char
	}, value)
}

func splitMessageLines(value string) []string {
	lines, start, previousCR := []string{}, 0, false
	for index, char := range value {
		if char == '\n' && previousCR {
			start = index + 1
			previousCR = false
			continue
		}
		previousCR = false
		if char == '\n' || char == '\r' || char == '\v' || char == '\f' || char >= '\x1c' && char <= '\x1e' || char == '\u0085' || char == '\u2028' || char == '\u2029' {
			lines = append(lines, value[start:index])
			start = index + utf8.RuneLen(char)
			previousCR = char == '\r'
		}
	}
	if start < len(value) {
		lines = append(lines, value[start:])
	}
	return lines
}

// MessageFailures returns only stable codes, never the message/subject text.
// The guard does not execute, persist or print untrusted commit-message data.
func MessageFailures(message *string, required bool) []string {
	if message == nil {
		if required {
			return []string{"commit-message-missing"}
		}
		return []string{}
	}
	raw := *message
	if len(raw) > 128*1024 || !utf8.ValidString(raw) {
		return []string{"message-invalid-text"}
	}
	normalized := strings.TrimFunc(raw, pythonSpace)
	lines := splitMessageLines(normalized)
	subject, body := "", ""
	if len(lines) > 0 {
		subject = strings.TrimFunc(lines[0], pythonSpace)
		body = strings.TrimFunc(strings.Join(lines[1:], "\n"), pythonSpace)
	}
	result := []string{}
	if strings.Contains(normalized, "\\n") {
		result = append(result, "literal-newline-escape")
	}
	classified := messageClass(subject)
	switch {
	case subject == "":
		result = append(result, "subject-missing")
	case utf8.RuneCountInString(subject) > 72:
		result = append(result, "subject-too-long")
	case generic.MatchString(classified):
		result = append(result, "subject-too-generic")
	case !conventional.MatchString(classified):
		result = append(result, "subject-not-conventional")
	}
	if utf8.RuneCountInString(body) < 120 {
		result = append(result, "body-too-short")
	}
	classifiedBody := messageClass(body)
	matches := make([][]int, len(sections))
	for index, section := range sections {
		matches[index] = section.pattern.FindStringIndex(classifiedBody)
		if matches[index] == nil {
			result = append(result, "missing-"+section.name+"-section")
		}
	}
	for index, match := range matches {
		if match == nil {
			continue
		}
		end := len(classifiedBody)
		for _, other := range matches {
			if other != nil && other[0] > match[0] && other[0] < end {
				end = other[0]
			}
		}
		if !cjk.MatchString(classifiedBody[match[1]:end]) {
			result = append(result, sections[index].name+"-section-not-chinese")
		}
	}
	if textpolicy.ContainsHighConfidenceCredential(normalized) {
		result = append(result, "message-contains-secret")
	}
	if messageHome.MatchString(normalized) {
		result = append(result, "message-contains-local-path")
	}
	return result
}

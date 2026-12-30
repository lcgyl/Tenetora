package governance

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

type MigrationReplacement struct {
	From           string `json:"from"`
	To             string `json:"to"`
	Count          int    `json:"count"`
	Category       string `json:"category"`
	Lines          []int  `json:"lines"`
	LinesTruncated bool   `json:"lines_truncated,omitempty"`
}
type MigrationRewrite struct {
	Path         string                 `json:"path"`
	Replacements []MigrationReplacement `json:"replacements"`
}

func migrationReplacementCategory(old string) string {
	if old == "Agent Harness" {
		return "brand-text"
	}
	for _, token := range []string{"Path.home", "${HOME}", "$HOME", "%USERPROFILE%", "~/", ".harness", "/agent-harness", "skills/agent-harness"} {
		if strings.Contains(old, token) {
			return "path-reference"
		}
	}
	for _, prefix := range []string{"use ", "skill:", "--skill ", "# ", "[agent-harness]", "for command_name", "for skill_name"} {
		if strings.HasPrefix(old, prefix) {
			return "instruction-reference"
		}
	}
	for _, token := range []string{"owner", "managed", "default"} {
		if strings.Contains(old, token) {
			return "metadata-reference"
		}
	}
	return "identifier-reference"
}
func replacementLines(text string, matches func(string) bool) ([]int, bool) {
	lines := []int{}
	number := 1
	for text != "" {
		end, consumed := len(text), len(text)
		for offset, r := range text {
			if r == '\n' || r == '\r' || r == '\v' || r == '\f' || r >= 0x1c && r <= 0x1e || r == 0x85 || r == 0x2028 || r == 0x2029 {
				end = offset
				consumed = offset + utf8.RuneLen(r)
				if r == '\r' && consumed < len(text) && text[consumed] == '\n' {
					consumed++
				}
				break
			}
		}
		if matches(text[:end]) {
			if len(lines) == 1024 {
				return lines, true
			}
			lines = append(lines, number)
		}
		text = text[consumed:]
		number++
	}
	return lines, false
}
func bareLegacyBlocked(b byte) bool {
	return b == '.' || b == '_' || b == '-' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}
func replaceBareLegacySkill(text string) (string, int) {
	const needle = "agent-harness/"
	var out strings.Builder
	offset, count := 0, 0
	for {
		index := strings.Index(text[offset:], needle)
		if index < 0 {
			out.WriteString(text[offset:])
			break
		}
		index += offset
		out.WriteString(text[offset:index])
		if index == 0 || !bareLegacyBlocked(text[index-1]) {
			out.WriteString("tenetora/")
			count++
		} else {
			out.WriteString(needle)
		}
		offset = index + len(needle)
	}
	return out.String(), count
}
func rewriteLegacyTextReport(text string, record bool) (string, []MigrationReplacement) {
	report := []MigrationReplacement{}
	apply := func(old, next string) {
		count := strings.Count(text, old)
		if count == 0 {
			return
		}
		if record {
			lines, truncated := replacementLines(text, func(line string) bool { return strings.Contains(line, old) })
			report = append(report, MigrationReplacement{old, next, count, migrationReplacementCategory(old), lines, truncated})
		}
		text = strings.ReplaceAll(text, old, next)
	}
	for _, pair := range legacyReplacements {
		apply(pair[0], pair[1])
	}
	before := text
	updated, count := replaceBareLegacySkill(text)
	if record && count > 0 {
		lines, truncated := replacementLines(before, func(line string) bool { _, count := replaceBareLegacySkill(line); return count > 0 })
		report = append(report, MigrationReplacement{"agent-harness/", "tenetora/", count, "identifier-reference", lines, truncated})
	}
	text = updated
	for _, command := range legacyCommands {
		apply("agent-harness "+command, "tenetora "+command)
	}
	return text, report
}
func appendMigrationRewrite(report *[]MigrationRewrite, file legacyFile) error {
	if preserveLegacySemantics(file.Path) || !utf8.Valid(file.Raw) {
		return nil
	}
	updated, replacements := rewriteLegacyTextReport(string(file.Raw), true)
	if len(replacements) == 0 || updated == string(file.Raw) {
		return nil
	}
	if string(rewrittenLegacyFile(file)) != updated {
		return nil
	}
	*report = append(*report, MigrationRewrite{file.Path, replacements})
	raw, _ := json.Marshal(*report)
	if len(raw) > 512*1024 {
		return errors.New("migration rewrite report exceeds metadata byte bound")
	}
	return nil
}
func legacyRewriteReport(tree legacyTree, adapters []legacyFile, value Classification) ([]MigrationRewrite, error) {
	report := []MigrationRewrite{}
	for _, file := range tree {
		top := strings.Split(file.Path, "/")[0]
		if file.Directory || value.Status != "legacy-owned" && (!slices.Contains(knownTop, top) || top == ".cache" || top == "tmp") {
			continue
		}
		if strings.HasPrefix(file.Path, "state/go-v1/") {
			continue
		}
		if err := appendMigrationRewrite(&report, file); err != nil {
			return nil, err
		}
	}
	for _, file := range adapters {
		if file.Path == ".gitignore" || file.Path == ".git/info/exclude" {
			continue
		}
		if err := appendMigrationRewrite(&report, file); err != nil {
			return nil, err
		}
	}
	return report, nil
}

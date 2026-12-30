package governance

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var fencedGuidance = lazypattern.New("(?s)```.*?```")
var inlineGuidance = lazypattern.New("`([^`]*)`")
var guidanceBullet = lazypattern.New(`^\s*(?:[-*]|[0-9]+[.)])\s*`)
var sourceMarkerLine = lazypattern.New(`(?im)^Source:\s*(.+?)\s*$`)

func normalizedGuidance(text string) string {
	text = fencedGuidance.ReplaceAllString(text, " ")
	text = inlineGuidance.ReplaceAllString(text, "$1")
	text = strings.Map(func(r rune) rune {
		r = unicode.ToLower(r)
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' {
			return r
		}
		return ' '
	}, text)
	return strings.Join(strings.Fields(text), " ")
}
func EquivalentGuidance(current, incoming string) bool {
	current = normalizedGuidance(current)
	normalized := normalizedGuidance(incoming)
	if current == "" || normalized == "" {
		return false
	}
	if utf8.RuneCountInString(normalized) >= 40 && strings.Contains(current, normalized) {
		return true
	}
	frontmatter := false
	lines := []string{}
	for _, raw := range strings.Split(strings.ReplaceAll(incoming, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if line == "---" {
			frontmatter = !frontmatter
			continue
		}
		if frontmatter || strings.HasPrefix(line, "#") {
			continue
		}
		line = guidanceBullet.ReplaceAllString(line, "")
		line = normalizedGuidance(strings.TrimSpace(line))
		if utf8.RuneCountInString(line) >= 8 {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return false
	}
	for _, line := range lines {
		if !strings.Contains(current, line) {
			return false
		}
	}
	return true
}
func ruleMarker(text string) string {
	if match := sourceMarkerLine.FindStringSubmatch(text); len(match) > 1 {
		return strings.TrimSpace(match[1])
	}
	return ""
}
func similarity(a, b string) float64 {
	left, right := strings.Fields(normalizedGuidance(a)), strings.Fields(normalizedGuidance(b))
	if len(left) == 0 || len(right) == 0 {
		return 0
	}
	setA, setB := map[string]bool{}, map[string]bool{}
	for _, word := range left {
		setA[word] = true
	}
	for _, word := range right {
		setB[word] = true
	}
	intersection := 0
	for word := range setA {
		if setB[word] {
			intersection++
		}
	}
	return float64(intersection) / float64(len(setA)+len(setB)-intersection)
}
func ruleOwnership(relative, text string, defaults map[string][]byte) map[string]any {
	marker := ruleMarker(text)
	hash := digest([]byte(text))
	entry := map[string]any{"path": publicFact(relative), "owner": "project", "origin": "manual-or-unknown", "source_marker": publicFact(marker), "sha256": hash, "semantic_hash": digest([]byte(normalizedGuidance(text))), "line_count": guidanceLineCount(text), "managed_by_tenetora": false, "default_match": "not-default-target", "update_policy": "preserve-project-owned"}
	knownMarker := strings.HasPrefix(marker, "Tenetora default") || strings.HasPrefix(marker, "Agent Harness default")
	if original, exists := defaults[relative]; exists {
		legacy := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(string(original), ".tenetora", ".harness"), "Tenetora", "Agent Harness"), "tenetora", "agent-harness")
		if hash == digest(original) || hash == digest([]byte(legacy)) {
			entry["owner"] = "tenetora"
			entry["origin"] = "tenetora-default"
			entry["managed_by_tenetora"] = true
			entry["default_match"] = "exact"
			entry["update_policy"] = "replace-only-while-exact-default"
			entry["brand_variant"] = "canonical"
			if hash != digest(original) {
				entry["brand_variant"] = "legacy"
			}
		} else if knownMarker {
			entry["origin"] = "project-modified-tenetora-default"
			entry["default_match"] = "modified"
		} else {
			entry["origin"] = "project-owned-default-target"
			entry["default_match"] = "target-occupied"
		}
		entry["default_source"] = strings.TrimPrefix(relative, Canonical+"/")
	} else if knownMarker {
		entry["origin"] = "project-moved-or-renamed-tenetora-default"
		entry["default_match"] = "renamed-or-moved"
	} else if strings.Contains(text, "## Migrated from `") {
		entry["origin"] = "migrated"
	} else if marker != "" && !strings.HasPrefix(marker, Canonical+"/") {
		entry["origin"] = "project-source"
	} else if strings.HasPrefix(marker, Canonical+"/") {
		entry["origin"] = "derived-project-rule"
	}
	type similar struct {
		Target string  `json:"default_target"`
		Score  float64 `json:"score"`
	}
	matches := []similar{}
	for target, content := range defaults {
		if target == relative || !strings.HasPrefix(target, Canonical+"/rules/") {
			continue
		}
		score := similarity(text, string(content))
		if score >= .45 {
			matches = append(matches, similar{target, float64(int(score*1000+.5)) / 1000})
		}
	}
	slices.SortFunc(matches, func(a, b similar) int {
		if a.Score > b.Score {
			return -1
		}
		if a.Score < b.Score {
			return 1
		}
		return strings.Compare(a.Target, b.Target)
	})
	if len(matches) > 5 {
		matches = matches[:5]
	}
	if len(matches) > 0 {
		entry["similar_defaults"] = matches
	}
	return entry
}

func guidanceLineCount(text string) int {
	if text == "" {
		return 0
	}
	return len(strings.Split(strings.TrimSuffix(text, "\n"), "\n"))
}

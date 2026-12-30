package governance

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

var generatedEvidenceReference = lazypattern.New(`\.tenetora/changes/[0-9]{4}-[0-9]{2}-[0-9]{2}-(?:ginit-[0-9a-f]{32}-)?extraction-(evidence\.json|report\.md)`)
var updateBlockHeader = lazypattern.New(`(?m)^[ \t]*<!--[ \t]*(?:TENETORA|AGENT_HARNESS)_UPDATE[ \t]+[^>\r\n]+-->[ \t]*\r?\n(?:[ \t]*\r?\n)*[ \t]*##[ \t]+Generated Baseline Update[^\r\n]*(?:\r?\n|$)`)
var updateBlockEnd = lazypattern.New(`(?m)^[ \t]*<!--[ \t]*(?:TENETORA|AGENT_HARNESS)_UPDATE_END[ \t]*-->[ \t]*(?:\r?\n|$)`)

type initUpdateArtifact struct {
	Path    string
	Content []byte
	Private bool
}
type initUpdateRecord struct {
	Path      string `json:"path"`
	Strategy  string `json:"strategy"`
	Outcome   string `json:"outcome"`
	Artifact  string `json:"artifact,omitempty"`
	BeforeSHA string `json:"before_sha256"`
	AfterSHA  string `json:"after_sha256,omitempty"`
}
type initUpdateDecision struct {
	Action         string
	After          []byte
	Artifacts      []initUpdateArtifact
	Patch          []byte
	Record         *initUpdateRecord
	SemanticChange bool
}

func semanticUpdatePath(relative string) bool {
	if relative == "AGENTS.md" || relative == "CLAUDE.md" || relative == "CLAUDE.local.md" {
		return true
	}
	return strings.HasPrefix(relative, Canonical+"/") && !strings.HasPrefix(relative, Canonical+"/changes/") && strings.Contains("|.md|.mdx|.txt|.mdc|", "|"+strings.ToLower(path.Ext(relative))+"|")
}
func factRefreshPath(relative string) bool {
	return relative == Canonical+"/state/current-evidence.json" || relative == Canonical+"/changes/INDEX.md" || relative == modulesIndexPath || moduleEvidencePath(relative)
}
func updateArtifactPath(relative string) string {
	return strings.ReplaceAll(relative, Canonical+"/", "harness/")
}
func normalizedGeneratedUpdate(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	fence := updateFence{}
	for n, line := range lines {
		if fence.width == 0 && generatedProvenanceLine(line) {
			lines[n] = generatedEvidenceReference.ReplaceAllString(line, Canonical+"/changes/current-extraction-${1}")
		}
		fence.consume(line)
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func generatedProvenanceLine(line string) bool {
	line = strings.TrimRight(line, " \t")
	for _, pair := range [][2]string{{"Source: `", "`"}, {"- Project facts: `", "`; commands and architecture are inferred from declared sources, not executed observations."}} {
		if !strings.HasPrefix(line, pair[0]) || !strings.HasSuffix(line, pair[1]) {
			continue
		}
		body := strings.TrimSuffix(strings.TrimPrefix(line, pair[0]), pair[1])
		if match := generatedEvidenceReference.FindStringIndex(body); match != nil && match[0] == 0 && match[1] == len(body) {
			return true
		}
	}
	return false
}
func lowSignalUpdate(text string) bool {
	text = strings.ToLower(text)
	for _, marker := range []string{"detected modules: `0`", "detected technologies: unknown", "unknown: detailed architecture requires source review", "unknown: project-specific conventions require source review", "use `.tenetora/wiki/architecture.md` for extracted runtime shape and module evidence", "unknown: no source architecture was inferred", "unknown: no source modules were inferred"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// Bounded fence tracking protects literal examples; it does not interpret
// arbitrary Markdown or promote any content into reviewed project rules.
type updateFence struct {
	marker byte
	width  int
}

func (f *updateFence) consume(line string) {
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
	}
	if indent > 3 || indent == len(line) {
		return
	}
	line = line[indent:]
	marker := line[0]
	if marker != '`' && marker != '~' {
		return
	}
	width := 0
	for width < len(line) && line[width] == marker {
		width++
	}
	if width < 3 {
		return
	}
	rest := line[width:]
	if f.width > 0 {
		if marker == f.marker && width >= f.width && strings.Trim(rest, " \t\r\n") == "" {
			f.width = 0
			f.marker = 0
		}
	} else if marker != '`' || !strings.Contains(rest, "`") {
		f.marker = marker
		f.width = width
	}
}
func updateFenceRanges(text string) [][2]int {
	result := [][2]int{}
	fence := updateFence{}
	start := 0
	for offset := 0; offset < len(text); {
		end := len(text)
		if n := strings.IndexByte(text[offset:], '\n'); n >= 0 {
			end = offset + n + 1
		}
		before := fence.width
		fence.consume(text[offset:end])
		if before == 0 && fence.width > 0 {
			start = offset
		}
		if before > 0 && fence.width == 0 {
			result = append(result, [2]int{start, end})
		}
		offset = end
	}
	if fence.width > 0 {
		result = append(result, [2]int{start, len(text)})
	}
	return result
}
func updatePositionInFence(ranges [][2]int, position int) bool {
	n := sort.Search(len(ranges), func(n int) bool { return ranges[n][1] > position })
	return n < len(ranges) && ranges[n][0] <= position
}

// Only recognized generated blocks are removed. End-marked blocks retain the
// authored suffix; marker examples inside fenced code are not runtime blocks.
func stripGeneratedUpdates(text string) (string, error) {
	headers := updateBlockHeader.FindAllStringIndex(text, -1)
	if len(headers) > 256 {
		return "", errors.New("generated update block count exceeds bound")
	}
	ranges := updateFenceRanges(text)
	ends := updateBlockEnd.FindAllStringIndex(text, -1)
	removals := [][2]int{}
	for n := len(headers) - 1; n >= 0; n-- {
		header := headers[n]
		if updatePositionInFence(ranges, header[0]) || strings.HasPrefix(text[header[0]:], "    ") || strings.HasPrefix(text[header[0]:], "\t") {
			continue
		}
		end := len(text)
		for _, match := range ends {
			if match[0] >= header[1] && !updatePositionInFence(ranges, match[0]) {
				end = match[1]
				break
			}
		}
		start := header[0]
		prefix := strings.TrimRight(text[:start], "\r\n \t")
		if strings.HasSuffix(prefix, "\n---") || prefix == "---" {
			start = len(prefix) - 3
		}
		removals = append(removals, [2]int{start, end})
	}
	sort.Slice(removals, func(a, b int) bool { return removals[a][0] < removals[b][0] })
	merged := [][2]int{}
	for _, span := range removals {
		if len(merged) > 0 && merged[len(merged)-1][1] >= span[0] {
			merged[len(merged)-1][1] = max(merged[len(merged)-1][1], span[1])
		} else {
			merged = append(merged, span)
		}
	}
	for n := len(merged) - 1; n >= 0; n-- {
		span := merged[n]
		text = text[:span[0]] + text[span[1]:]
	}
	return text, nil
}

func mergedUpdateCandidate(current, generated string) (string, error) {
	cleaned, err := stripGeneratedUpdates(current)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(cleaned, " \t\r\n")
	body := strings.TrimRight(generated, " \t\r\n")
	if body == "" || strings.Contains(normalizedGeneratedUpdate(base), normalizedGeneratedUpdate(body)) || base != "" && lowSignalUpdate(body) {
		return cleaned, nil
	}
	hash := digest([]byte(normalizedGeneratedUpdate(body)))[:12]
	block := "---\n\n<!-- TENETORA_UPDATE " + hash + " -->\n\n## Generated Baseline Update " + hash + "\n\nThe following content was generated by `tenetora init`. Review it before promoting it into project guidance.\n\n" + body + "\n\n<!-- TENETORA_UPDATE_END -->\n"
	if base == "" {
		return block, nil
	}
	return base + "\n\n" + block, nil
}

func candidateArtifact(relative string, body []byte) initUpdateArtifact {
	key := digest(append(append([]byte(relative), 0), []byte(normalizedGeneratedUpdate(string(body)))...))[:32]
	return initUpdateArtifact{Canonical + "/changes/update-candidates/gup-" + key + "/" + updateArtifactPath(relative), body, true}
}
func backupArtifact(relative, id string, before []byte) initUpdateArtifact {
	return initUpdateArtifact{Canonical + "/changes/backups/" + id + "/" + updateArtifactPath(relative), append([]byte{}, before...), true}
}
func wholeFilePatch(relative string, before, after []byte) []byte {
	lines := func(raw []byte) []string {
		if len(raw) == 0 {
			return nil
		}
		return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	old, newLines := lines(before), lines(after)
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ generated/%s\n@@ -%d,%d +%d,%d @@\n", relative, relative, min(1, len(old)), len(old), min(1, len(newLines)), len(newLines))
	for _, item := range []struct {
		prefix string
		lines  []string
		raw    []byte
	}{{"-", old, before}, {"+", newLines, after}} {
		for _, line := range item.lines {
			out.WriteString(item.prefix + line + "\n")
		}
		if len(item.raw) > 0 && item.raw[len(item.raw)-1] != '\n' {
			out.WriteString("\\ No newline at end of file\n")
		}
	}
	return []byte(out.String())
}

// This is the frozen update precedence, with private recovery copies whenever
// an explicit operation replaces existing bytes. Packaged defaults stay
// missing-only; no strategy marks generated guidance semantically reviewed.
func decideInitUpdate(file BaselineFile, before []byte, options InitOptions, id string) (initUpdateDecision, error) {
	result := initUpdateDecision{Action: "preserve-existing"}
	if bytes.Equal(before, file.Content) {
		result.Action = "unchanged"
		return result, nil
	}
	if file.Default {
		return result, nil
	}
	strategy := options.UpdateStrategy
	record := func(outcome, artifact string) {
		result.Record = &initUpdateRecord{file.Path, strategy, outcome, artifact, digest(before), ""}
		if result.After != nil {
			result.Record.AfterSHA = digest(result.After)
		}
	}
	replace := func(action string, semantic bool) {
		result.After = append([]byte{}, file.Content...)
		result.Action = action
		result.SemanticChange = semantic
		backup := backupArtifact(file.Path, id, before)
		result.Artifacts = append(result.Artifacts, backup)
		record(action, backup.Path)
	}
	if strategy != "skip" && factRefreshPath(file.Path) {
		replace("refresh-fact-artifact", false)
		return result, nil
	}
	if strategy != "skip" && semanticUpdatePath(file.Path) {
		if !utf8.Valid(before) || !utf8.Valid(file.Content) {
			return result, errors.New("semantic update requires valid UTF-8; original file preserved")
		}
		cleaned := string(before)
		if strategy == "merge" && strings.ToLower(path.Ext(file.Path)) != ".mdc" {
			var err error
			cleaned, err = stripGeneratedUpdates(cleaned)
			if err != nil {
				return result, err
			}
			if cleaned != string(before) {
				result.After = []byte(strings.TrimRight(cleaned, " \r\n\t") + "\n")
				result.SemanticChange = true
				result.Artifacts = append(result.Artifacts, backupArtifact(file.Path, id, before))
				result.Action = "clean-generated-update-blocks"
			}
		}
		candidate := string(file.Content)
		var err error
		if strings.ToLower(path.Ext(file.Path)) != ".mdc" {
			candidate, err = mergedUpdateCandidate(cleaned, string(file.Content))
		}
		if err != nil {
			return result, err
		}
		if normalizedGeneratedUpdate(candidate) == normalizedGeneratedUpdate(cleaned) {
			if result.After == nil {
				result.Action = "skip-unchanged-semantic-candidate"
			} else {
				record("clean-generated-update-blocks", result.Artifacts[0].Path)
			}
			return result, nil
		}
		artifact := candidateArtifact(file.Path, []byte(candidate))
		result.Artifacts = append(result.Artifacts, artifact)
		if result.After == nil {
			result.Action = "semantic-candidate"
		}
		record("semantic-candidate; source-preserved", artifact.Path)
		return result, nil
	}
	if semanticUpdatePath(file.Path) && normalizedGeneratedUpdate(string(before)) == normalizedGeneratedUpdate(string(file.Content)) {
		result.Action = "unchanged"
		return result, nil
	}
	if options.Force || strategy == "replace" || strategy == "backup" {
		replace("replace-with-private-backup", semanticUpdatePath(file.Path))
		return result, nil
	}
	if strategy == "diff" {
		result.Action = "diff-recorded"
		result.Patch = wholeFilePatch(file.Path, before, file.Content)
		record("diff-recorded", Canonical+"/changes/"+id+"-update-diff.patch")
		return result, nil
	}
	if strategy == "merge" {
		artifact := candidateArtifact(file.Path, file.Content)
		result.Artifacts = append(result.Artifacts, artifact)
		result.Action = "candidate"
		record("candidate", artifact.Path)
	}
	return result, nil
}

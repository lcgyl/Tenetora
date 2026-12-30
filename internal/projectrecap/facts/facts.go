// Package facts renders bounded public recap data without importing the audit
// engine or the writer. It grants no quality acceptance or operation authority.
package facts

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

type Issue struct{ Code, Path, Message string }
type Document struct {
	Day                           string
	ValidationStatus, AuditStatus string
	Scores                        map[string]int
	Failures, Blocking, Warnings  []Issue
}

func scoreOrder() []string {
	return []string{"stability", "reliability", "control", "content_density", "governance_effectiveness", "overall"}
}
func Public(value string) string {
	if textpolicy.ContainsCredential(value) {
		return "<redacted>"
	}
	return inputguard.RedactOutput(value)
}
func Normalize(value Document) (Document, error) {
	parsed, err := time.Parse("2006-01-02", value.Day)
	if err != nil || parsed.Format("2006-01-02") != value.Day {
		return Document{}, errors.New("recap requires an exact observation day")
	}
	if value.ValidationStatus != "pass" && value.ValidationStatus != "fail" && value.ValidationStatus != "blocked" {
		return Document{}, errors.New("invalid recap validation status")
	}
	if value.AuditStatus != "pass" && value.AuditStatus != "warn" && value.AuditStatus != "fail" && value.AuditStatus != "blocked" {
		return Document{}, errors.New("invalid recap audit status")
	}
	if len(value.Scores) != 6 {
		return Document{}, errors.New("recap requires the complete shared score projection")
	}
	result := value
	result.Scores = map[string]int{}
	for _, key := range scoreOrder() {
		score, present := value.Scores[key]
		if !present || score < 0 || score > 100 {
			return Document{}, errors.New("invalid recap score projection")
		}
		result.Scores[key] = score
	}
	clean := func(items []Issue) ([]Issue, error) {
		if len(items) > 512 {
			return nil, errors.New("recap issue projection exceeds its bound")
		}
		out := []Issue{}
		for _, item := range items {
			if len(item.Code)+len(item.Path)+len(item.Message) > 16384 || !utf8.ValidString(item.Code+item.Path+item.Message) {
				return nil, errors.New("recap issue metadata exceeds its bound")
			}
			out = append(out, Issue{Public(item.Code), Public(item.Path), Public(item.Message)})
		}
		return out, nil
	}
	if result.Failures, err = clean(value.Failures); err != nil {
		return Document{}, err
	}
	if result.Blocking, err = clean(value.Blocking); err != nil {
		return Document{}, err
	}
	if result.Warnings, err = clean(value.Warnings); err != nil {
		return Document{}, err
	}
	return result, nil
}
func ReportPath(day string) string { return ".tenetora/changes/" + day + "-recap.md" }
func Markdown(value Document) ([]byte, error) {
	value, err := Normalize(value)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Harness Recap\n\nDate: %s\n\n- Changes index: `.tenetora/changes/INDEX.md`\n\n## Validation\n\nStatus: %s\n\n", value.Day, value.ValidationStatus)
	issues := func(items []Issue) {
		if len(items) == 0 {
			out.WriteString("- None.\n")
			return
		}
		for _, item := range items {
			fmt.Fprintf(&out, "- `%s` `%s`: %s\n", item.Code, item.Path, item.Message)
		}
	}
	issues(value.Failures)
	fmt.Fprintf(&out, "\n## Engineering Audit\n\nStatus: %s\n\n### Scores\n\n", value.AuditStatus)
	for _, key := range scoreOrder() {
		fmt.Fprintf(&out, "- %s: %d/100\n", key, value.Scores[key])
	}
	out.WriteString("\n### Blocking Issues\n\n")
	issues(value.Blocking)
	out.WriteString("\n### Warnings\n\n")
	issues(value.Warnings)
	if out.Len() > 2*1024*1024 {
		return nil, errors.New("recap rendered facts exceed their output bound")
	}
	return []byte(out.String()), nil
}
func ProgressBlock(value Document) ([]byte, error) {
	value, err := Normalize(value)
	if err != nil {
		return nil, err
	}
	scores := []string{}
	for _, key := range scoreOrder() {
		scores = append(scores, fmt.Sprintf("%s %d", key, value.Scores[key]))
	}
	return []byte(fmt.Sprintf("## Last Recap\n\nDate: %s\nValidation: %s\nAudit: %s\nScores: %s\nReport: %s\n\n", value.Day, value.ValidationStatus, value.AuditStatus, strings.Join(scores, ", "), ReportPath(value.Day))), nil
}

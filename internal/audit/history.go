package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const scoreEventKind = "audit-score-v1"

var historyIdentity = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{3,127}$`)

// ScoreRun is advisory metric history. It has no claim, execution receipt or
// permission fields and cannot satisfy a completion/commit/review obligation.
type ScoreRun struct {
	At             string         `json:"at"`
	Status         string         `json:"status"`
	Scores         map[string]int `json:"scores"`
	ScoreModel     Model          `json:"score_model"`
	Warnings       int            `json:"warnings"`
	BlockingIssues int            `json:"blocking_issues"`
	Module         *string        `json:"module"`
}
type Trend struct {
	Version int        `json:"version"`
	Runs    []ScoreRun `json:"runs"`
}

func ScoreSnapshot(report Report, now time.Time) (ScoreRun, error) {
	value := ScoreRun{}
	if now.IsZero() || validateReport(report) != nil {
		return value, errors.New("score history requires a complete typed report and observed timestamp")
	}
	value = ScoreRun{At: now.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05+00:00"), Status: report.Status, Scores: map[string]int{}, ScoreModel: ScoreModel(), Warnings: len(report.Warnings), BlockingIssues: len(report.BlockingIssues)}
	for key, score := range report.Scores {
		value.Scores[key] = score
	}
	if report.Module != nil {
		module := report.Module.Requested
		value.Module = &module
	}
	return value, nil
}

func validateRun(value ScoreRun) error {
	at, err := time.Parse(time.RFC3339, value.At)
	if err != nil || at.IsZero() || value.ScoreModel != ScoreModel() || value.Scores == nil || len(value.Scores) != 6 || value.Warnings < 0 || value.BlockingIssues < 0 || value.Warnings+value.BlockingIssues > 512 {
		return errors.New("native audit score event is invalid")
	}
	if value.Status != "pass" && value.Status != "warn" && value.Status != "fail" && value.Status != "blocked" {
		return errors.New("native audit score status is invalid")
	}
	if value.Module != nil && (len(*value.Module) > 4096 || !utf8.ValidString(*value.Module) || strings.IndexFunc(*value.Module, unicode.IsControl) >= 0 || textpolicy.ContainsCredential(*value.Module)) {
		return errors.New("native audit score module selector is invalid")
	}
	for _, key := range append(Categories(), "overall") {
		score, ok := value.Scores[key]
		if !ok || score < 0 || score > 100 {
			return errors.New("native audit score dimensions are invalid")
		}
	}
	total := 0
	for _, key := range categories {
		total += value.Scores[key]
	}
	if value.Scores["overall"] != int(math.RoundToEven(float64(total)/float64(len(categories)))) {
		return errors.New("native audit overall score differs from its categories")
	}
	if value.Status != "blocked" {
		expected := "pass"
		if value.BlockingIssues > 0 {
			expected = "fail"
		} else if value.Warnings > 0 || value.Scores["overall"] < 90 {
			expected = "warn"
		}
		if value.Status != expected {
			return errors.New("native audit score status differs from issue counts")
		}
	}
	return nil
}

func decodeScoreRun(raw []byte) (ScoreRun, error) {
	var value ScoreRun
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil || len(fields) != 7 {
		return value, errors.New("invalid native score event fields")
	}
	_, present := fields["module"]
	if !present {
		return value, errors.New("native score module selection is missing")
	}
	for _, key := range []string{"at", "status", "scores", "score_model", "warnings", "blocking_issues"} {
		value, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ScoreRun{}, errors.New("native score event requires exact non-null fields")
		}
	}
	if strictjson.Decode(raw, &value) != nil {
		return value, errors.New("native score event decoding failed")
	}
	if strictjson.DecodeFields(fields["score_model"], &value.ScoreModel, "id", "base", "blocking_penalty", "warning_penalty", "range", "overall", "interpretation") != nil {
		return value, errors.New("native score model has invalid fields")
	}
	var modelFields map[string]json.RawMessage
	json.Unmarshal(fields["score_model"], &modelFields)
	var scoreRange []int
	if strictjson.Decode(modelFields["range"], &scoreRange) != nil || len(scoreRange) != 2 {
		return value, errors.New("native score range is invalid")
	}
	var scores map[string]json.RawMessage
	if strictjson.Decode(fields["scores"], &scores) != nil || len(scores) != 6 {
		return value, errors.New("native score dimensions are invalid")
	}
	for _, key := range append(Categories(), "overall") {
		raw, ok := scores[key]
		if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return value, errors.New("native score dimension is missing or null")
		}
	}
	return value, validateRun(value)
}

// RecordHistory is the ONLY engine operation that writes. The caller must
// explicitly request it (audit --record-history); evaluation never calls it.
// Native journal publication is recoverable/serialized by its shared domain,
// and existing legacy score-history bytes are preserved without authority.
func RecordHistory(ctx context.Context, store *safeio.Store, report Report, owner, session string, now time.Time) (ScoreRun, error) {
	value, err := ScoreSnapshot(report, now)
	if err != nil {
		return value, err
	}
	if store == nil || store.Path() != report.Root || !textpolicy.Opaque(owner, historyIdentity.Compiled()) || session != "" && !textpolicy.Opaque(session, historyIdentity.Compiled()) {
		return ScoreRun{}, errors.New("audit score report belongs to another selected project")
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return ScoreRun{}, errors.New("audit history requires existing safe project governance")
	}
	if _, err := history.ReadRetained(ctx, store); err != nil {
		return ScoreRun{}, err
	}
	if err := stateformat.Ensure(store); err != nil {
		return ScoreRun{}, err
	}
	_, err = history.Append(ctx, store, owner, session, scoreEventKind, marshal(value))
	return value, err
}

// ReadTrend returns the most recent 200 native score snapshots after the
// authoritative reader validates EVERY retained event/archive/view. Missing
// history is an empty trend; corruption is preserved and returned as error.
func ReadTrend(ctx context.Context, store *safeio.Store) (Trend, error) {
	value := Trend{Version: 1, Runs: []ScoreRun{}}
	if store == nil {
		return value, errors.New("score trend requires an explicit project store")
	}
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return value, err
	}
	for _, event := range journal.Events {
		if event.Body.Kind != scoreEventKind {
			continue
		}
		run, decodeErr := decodeScoreRun(event.Body.Data)
		if decodeErr != nil {
			return Trend{Version: 1, Runs: []ScoreRun{}}, errors.New("invalid native audit score history; retained data preserved")
		}
		value.Runs = append(value.Runs, run)
	}
	if len(value.Runs) > 200 {
		value.Runs = value.Runs[len(value.Runs)-200:]
	}
	return value, ctx.Err()
}

func TrendMarkdown(value Trend) string {
	var output strings.Builder
	output.WriteString("# Tenetora Audit Trend\n\n")
	if len(value.Runs) == 0 {
		output.WriteString("No audit score history recorded yet. Run `tenetora audit --record-history`.\n")
		return output.String()
	}
	output.WriteString("| At | Status | Stability | Reliability | Control | Content Density | Governance | Overall | Warnings | Blocks |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	start := max(0, len(value.Runs)-10)
	for _, run := range value.Runs[start:] {
		fmt.Fprintf(&output, "| %s | `%s` | %d | %d | %d | %d | %d | %d | %d | %d |\n", run.At, run.Status, run.Scores["stability"], run.Scores["reliability"], run.Scores["control"], run.Scores["content_density"], run.Scores["governance_effectiveness"], run.Scores["overall"], run.Warnings, run.BlockingIssues)
	}
	return output.String()
}

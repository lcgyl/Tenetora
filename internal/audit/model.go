// Package audit provides the shared deterministic engineering assessment for
// audit, review and recap. Evaluation never runs discovered project commands,
// repairs project files, imports Python execution authority or records history.
package audit

import (
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/validation"
)

const Format = "tenetora-go-audit-v1"

var categories = []string{"stability", "reliability", "control", "content_density", "governance_effectiveness"}

func baseLimitations() []string {
	return []string{"deterministic heuristic inspection; not semantic review or execution authority", "discovered project commands and hooks are not executed", "legacy Python execution evidence is preserved but never consumed as authority"}
}

// Categories returns the frozen five engineering dimensions in report order.
func Categories() []string { return append([]string{}, categories...) }

type Issue struct {
	Severity       string `json:"severity"`
	Category       string `json:"category"`
	Code           string `json:"code"`
	Path           string `json:"path"`
	Message        string `json:"message"`
	Recommendation string `json:"recommendation"`
}

type Model struct {
	ID              string `json:"id"`
	Base            int    `json:"base"`
	BlockingPenalty int    `json:"blocking_penalty"`
	WarningPenalty  int    `json:"warning_penalty"`
	Range           [2]int `json:"range"`
	Overall         string `json:"overall"`
	Interpretation  string `json:"interpretation"`
}

// ScoreModel retains the frozen heuristic. It is not measured productivity,
// semantic review, execution evidence, or authorization to perform an action.
func ScoreModel() Model {
	return Model{"issue-count-v1", 100, 35, 10, [2]int{0, 100}, "unweighted mean of category scores", "An issue-count heuristic, not a calibrated quality or productivity measurement. A score of 100 means these checks found no counted issues."}
}

type Breakdown struct {
	Base              int `json:"base"`
	BlockingCount     int `json:"blocking_count"`
	WarningCount      int `json:"warning_count"`
	BlockingDeduction int `json:"blocking_deduction"`
	WarningDeduction  int `json:"warning_deduction"`
	Score             int `json:"score"`
}

type Dimension struct {
	Status         string    `json:"status"`
	Score          int       `json:"score"`
	ScoreBreakdown Breakdown `json:"score_breakdown"`
	Issues         []string  `json:"issues"`
	Summary        string    `json:"summary"`
}

type Module struct {
	Requested    string           `json:"requested"`
	Found        bool             `json:"found"`
	SourceHashes int              `json:"source_hashes"`
	Commands     []map[string]any `json:"commands"`
}

type Options struct {
	Now                   time.Time
	Module                string
	beforeClaimInspection func()
}

type Report struct {
	Format          string               `json:"format"`
	Root            string               `json:"root"`
	Profile         string               `json:"profile"`
	Status          string               `json:"status"`
	Scores          map[string]int       `json:"scores"`
	ScoreModel      Model                `json:"score_model"`
	Dimensions      map[string]Dimension `json:"dimensions"`
	BlockingIssues  []Issue              `json:"blocking_issues"`
	Warnings        []Issue              `json:"warnings"`
	Recommendations []string             `json:"recommendations"`
	CheckedFiles    []string             `json:"checked_files"`
	Module          *Module              `json:"module,omitempty"`
	Validation      validation.Result    `json:"validation"`
	Incomplete      bool                 `json:"incomplete"`
	Limitations     []string             `json:"limitations"`
}

func ScoreBreakdown(category string, blocking, warnings []Issue) Breakdown {
	result := Breakdown{Base: 100}
	for _, value := range blocking {
		if value.Category == category {
			result.BlockingCount++
		}
	}
	for _, value := range warnings {
		if value.Category == category {
			result.WarningCount++
		}
	}
	result.BlockingDeduction, result.WarningDeduction = 35*result.BlockingCount, 10*result.WarningCount
	result.Score = max(0, min(100, 100-result.BlockingDeduction-result.WarningDeduction))
	return result
}

func finish(report *Report) {
	report.ScoreModel, report.Scores, report.Dimensions = ScoreModel(), map[string]int{}, map[string]Dimension{}
	total := 0
	for _, category := range categories {
		breakdown := ScoreBreakdown(category, report.BlockingIssues, report.Warnings)
		status := "pass"
		if breakdown.BlockingCount > 0 {
			status = "fail"
		} else if breakdown.WarningCount > 0 || breakdown.Score < 90 {
			status = "warn"
		}
		codes := []string{}
		for _, values := range [][]Issue{report.BlockingIssues, report.Warnings} {
			for _, value := range values {
				if value.Category == category {
					codes = append(codes, value.Code)
				}
			}
		}
		report.Scores[category] = breakdown.Score
		total += breakdown.Score
		report.Dimensions[category] = Dimension{status, breakdown.Score, breakdown, codes, frozen.DimensionSummaries[category][status]}
	}
	// Python round uses ties-to-even, rather than Go's default away from zero.
	report.Scores["overall"] = int(math.RoundToEven(float64(total) / float64(len(categories))))
	report.Status = "pass"
	if len(report.BlockingIssues) > 0 {
		report.Status = "fail"
	} else if len(report.Warnings) > 0 || report.Scores["overall"] < 90 {
		report.Status = "warn"
	}
	if report.Incomplete {
		report.Status = "blocked"
	}
	report.Recommendations = []string{}
	seen := map[string]bool{}
	for _, list := range [][]Issue{report.BlockingIssues, report.Warnings} {
		for _, item := range list {
			if item.Recommendation != "" && !seen[item.Recommendation] {
				seen[item.Recommendation] = true
				report.Recommendations = append(report.Recommendations, item.Recommendation)
			}
		}
	}
}

// ExitCode preserves audit's informational default. Strict mode rejects a
// blocking issue OR any category/overall score BELOW the explicit threshold.
// An incomplete observation is always an operational block (2), never a pass.
func ExitCode(report Report, strict bool, minScore int) int {
	if report.Incomplete || report.Status == "blocked" {
		return 2
	}
	if !strict {
		return 0
	}
	if report.Status == "fail" {
		return 1
	}
	for _, score := range report.Scores {
		if score < minScore {
			return 1
		}
	}
	return 0
}

type catalogRule struct {
	Severity, Category, Path, Message, Recommendation string
	MessageParams                                     []string `json:"message_params"`
	RecommendationParams                              []string `json:"recommendation_params"`
}
type catalog struct {
	Baseline           string                         `json:"baseline"`
	SourceSHA256       string                         `json:"source_sha256"`
	Required           map[string][]string            `json:"required_files"`
	Critical           []string                       `json:"critical_required"`
	Provenance         []string                       `json:"provenance_paths"`
	DensityDirectories []string                       `json:"content_density_dirs"`
	ContextSlots       map[string][][]string          `json:"governance_context_slots"`
	Rules              map[string]catalogRule         `json:"rules"`
	DimensionSummaries map[string]map[string]string   `json:"dimension_summaries"`
	FrameworkConflicts map[string]map[string][]string `json:"test_framework_conflicts"`
}

//go:embed catalog.json
var catalogBytes []byte
var frozen = func() catalog {
	var value catalog
	if json.Unmarshal(catalogBytes, &value) != nil || value.Baseline != "36b185d6ed45c4918fa63284c88257e7c616cd47" || len(value.Rules) < 50 {
		panic("invalid frozen audit catalog")
	}
	return value
}()

func replaceDetail(template string, details []string, fallback string) string {
	for strings.Contains(template, "{detail}") {
		detail := fallback
		if len(details) > 0 {
			detail, details = details[0], details[1:]
		}
		template = strings.Replace(template, "{detail}", detail, 1)
	}
	return template
}

func validateReport(value Report) error {
	if value.Format != Format || value.Profile != "engineering" || value.ScoreModel != ScoreModel() || value.Scores == nil || len(value.Scores) != 6 || value.BlockingIssues == nil || value.Warnings == nil {
		return errors.New("invalid audit score report")
	}
	copy := value
	for index, list := range [][]Issue{value.BlockingIssues, value.Warnings} {
		severity := "warning"
		if index == 0 {
			severity = "block"
		}
		for _, item := range list {
			if item.Severity != severity || !slices.Contains(categories, item.Category) || item.Code == "" {
				return errors.New("audit report contains invalid counted issues")
			}
		}
	}
	if len(value.BlockingIssues)+len(value.Warnings) > validation.MaxFindings {
		return errors.New("audit report findings exceed their bound")
	}
	finish(&copy)
	for key, score := range copy.Scores {
		actual, present := value.Scores[key]
		if !present || actual != score {
			return errors.New("audit scores differ from counted issues")
		}
	}
	if value.Status != copy.Status {
		return errors.New("audit status differs from counted issues")
	}
	return nil
}

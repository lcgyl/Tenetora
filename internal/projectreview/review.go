// Package projectreview coordinates the existing shared audit with an explicit
// defaults-review attestation. It creates no goal completion or operation proof.
package projectreview

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/audit"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"github.com/lcgyl/tenetora/internal/validation"
)

const Format = "tenetora-go-project-review-v1"

type Options struct {
	Now                     time.Time
	ConfirmDefaultsReviewed bool
}
type Changes struct {
	IndexPath    string `json:"index_path,omitempty"`
	IndexText    string `json:"index_text,omitempty"`
	LatestReport string `json:"latest_update_report,omitempty"`
	LatestDiff   string `json:"latest_update_diff,omitempty"`
}
type Result struct {
	Format                string                             `json:"format"`
	Status                string                             `json:"status"`
	ReadOnly              bool                               `json:"read_only"`
	ReviewedScope         string                             `json:"reviewed_scope"`
	Validation            validation.Result                  `json:"validation"`
	Audit                 audit.Report                       `json:"audit"`
	StrictAuditExit       int                                `json:"strict_audit_exit"`
	Changes               Changes                            `json:"changes"`
	DefaultsStatus        string                             `json:"defaults_review_status"`
	Metadata              *governance.DefaultsReviewMutation `json:"defaults_review_metadata,omitempty"`
	ExitCode              int                                `json:"exit_code"`
	AuthorizationEligible bool                               `json:"authorization_eligible"`
	Limitations           []string                           `json:"limitations"`
}

func changes(ctx context.Context, store *safeio.Store) (Changes, error) {
	result := Changes{}
	raw, err := store.ReadFile(".tenetora/changes/INDEX.md", 512*1024)
	if err == nil {
		result.IndexPath = ".tenetora/changes/INDEX.md"
		result.IndexText = inputguard.RedactOutput(string(raw))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return result, errors.New("review changes index is unsafe, unreadable or exceeds its bound")
	}
	entries, err := store.ReadDirBounded(ctx, ".tenetora/changes", 10000)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	type candidate struct {
		path string
		at   time.Time
	}
	reports, diffs := []candidate{}, []candidate{}
	for _, entry := range entries {
		report, diff := strings.HasSuffix(entry.Name(), "-update-report.md"), strings.HasSuffix(entry.Name(), "-update-diff.patch")
		if !report && !diff {
			continue
		}
		path := ".tenetora/changes/" + entry.Name()
		kind, err := store.EntryKind(path)
		if err != nil || !kind.IsRegular() {
			return result, errors.New("review update artifact is unsafe or not a regular file")
		}
		info, err := entry.Info()
		if err != nil {
			return result, err
		}
		if info.Size() > 16*1024*1024 {
			return result, errors.New("review artifact exceeds its bound")
		}
		item := candidate{path, info.ModTime()}
		if report {
			reports = append(reports, item)
		}
		if diff {
			diffs = append(diffs, item)
		}
	}
	choose := func(items []candidate) string {
		slices.SortFunc(items, func(a, b candidate) int {
			if a.at.Before(b.at) {
				return -1
			}
			if a.at.After(b.at) {
				return 1
			}
			return strings.Compare(a.path, b.path)
		})
		if len(items) == 0 {
			return ""
		}
		return items[len(items)-1].path
	}
	publicLocator := func(value string) string {
		if textpolicy.ContainsCredential(value) {
			return "<redacted-artifact>"
		}
		return inputguard.RedactOutput(value)
	}
	result.LatestReport, result.LatestDiff = publicLocator(choose(reports)), publicLocator(choose(diffs))
	return result, nil
}

func acceptable(report audit.Report) bool {
	if len(report.BlockingIssues) != 0 {
		return false
	}
	if report.Status == "pass" {
		return true
	}
	if report.Status != "warn" || len(report.Warnings) == 0 {
		return false
	}
	for _, item := range report.Warnings {
		if item.Code != "verification-completion-history-missing" && item.Code != "verification-latest-not-completion" {
			return false
		}
	}
	return true
}

func Review(ctx context.Context, root string, options Options) (Result, error) {
	result := Result{Format: Format, Status: "observed", ReadOnly: true, ReviewedScope: "selected-project-only", DefaultsStatus: "not-requested", Limitations: []string{"Explicit defaults review is a model attestation, not a goal-completion claim or permission.", "Repository selection used by an optional refresh does not imply other projects were reviewed."}}
	if options.Now.IsZero() {
		return result, errors.New("review requires one explicit observation time")
	}
	store, err := safeio.Open(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	input, inputErr := governance.ReadDefaultsReviewInput(store)
	if input != nil {
		defer input.Close()
	}
	observed, changesErr := changes(ctx, store)
	result.Changes = observed
	report, err := audit.Audit(ctx, store, audit.Options{Now: options.Now})
	result.Audit = report
	result.Validation = report.Validation
	if err != nil {
		result.Status = "blocked"
		result.ExitCode = 2
		return result, err
	}
	result.StrictAuditExit = audit.ExitCode(report, true, 80)
	if changesErr != nil {
		result.Status = "blocked"
		result.ExitCode = 2
		return result, changesErr
	}
	if !options.ConfirmDefaultsReviewed {
		return result, nil
	}
	result.DefaultsStatus = "refused"
	result.ExitCode = 2
	if result.Validation.ExitCode != 0 {
		return result, nil
	}
	if inputErr != nil {
		return result, inputErr
	}
	state := "audit-pending"
	if result.StrictAuditExit == 0 && acceptable(report) {
		state = "reviewed"
	}
	codes := []string{}
	for _, list := range [][]audit.Issue{report.Warnings, report.BlockingIssues} {
		for _, item := range list {
			codes = append(codes, item.Code)
		}
	}
	if len(codes) == 0 && state == "audit-pending" {
		codes = append(codes, "audit-not-passed")
	}
	result.ReadOnly = false
	mutation, err := governance.RecordDefaultsReview(ctx, store, input, state, codes, options.Now)
	result.Metadata = &mutation
	if mutation.OperationCommitted {
		result.DefaultsStatus = state
		result.Status = state
		if state == "reviewed" {
			result.ExitCode = 0
		}
	}
	if err != nil {
		result.ExitCode = 2
		return result, err
	}
	return result, nil
}

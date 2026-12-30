// Package projectrecap coordinates one actual shared engineering observation
// and an optional fixed recap publication. Rendering is never quality approval.
package projectrecap

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/audit"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/projectrecap/facts"
	"github.com/lcgyl/tenetora/internal/validation"
)

type Options struct {
	Now   time.Time
	Write bool
}
type Result struct {
	Format                string                       `json:"format"`
	Status                string                       `json:"status"`
	LocalDay              string                       `json:"local_day"`
	ObservedAt            string                       `json:"observed_at"`
	ReadOnly              bool                         `json:"read_only"`
	Validation            validation.Result            `json:"validation"`
	Audit                 audit.Report                 `json:"audit"`
	Written               []string                     `json:"written"`
	WriteResult           *governance.RecapWriteResult `json:"publication,omitempty"`
	QualityExitCode       int                          `json:"quality_exit_code"`
	ExitCode              int                          `json:"exit_code"`
	AuthorizationEligible bool                         `json:"authorization_eligible"`
	document              facts.Document
}

func publicValidation(value validation.Result) validation.Result {
	value.Findings = append([]validation.Finding{}, value.Findings...)
	for index, item := range value.Findings {
		item.Code = facts.Public(item.Code)
		item.Path = facts.Public(item.Path)
		item.Message = facts.Public(item.Message)
		value.Findings[index] = item
	}
	value.EvidenceFiles = append([]string{}, value.EvidenceFiles...)
	for index, path := range value.EvidenceFiles {
		value.EvidenceFiles[index] = facts.Public(path)
	}
	value.Limitations = append([]string{}, value.Limitations...)
	for index, item := range value.Limitations {
		value.Limitations[index] = facts.Public(item)
	}
	return value
}
func publicAudit(value audit.Report) audit.Report {
	value.Root = "<selected-project>"
	value.Validation = publicValidation(value.Validation)
	clean := func(items []audit.Issue) []audit.Issue {
		out := append([]audit.Issue{}, items...)
		for index, item := range out {
			item.Path = facts.Public(item.Path)
			item.Code = facts.Public(item.Code)
			item.Message = facts.Public(item.Message)
			item.Recommendation = facts.Public(item.Recommendation)
			out[index] = item
		}
		return out
	}
	value.Warnings = clean(value.Warnings)
	value.BlockingIssues = clean(value.BlockingIssues)
	value.CheckedFiles = append([]string{}, value.CheckedFiles...)
	for index, item := range value.CheckedFiles {
		value.CheckedFiles[index] = facts.Public(item)
	}
	value.Recommendations = append([]string{}, value.Recommendations...)
	for index, item := range value.Recommendations {
		value.Recommendations[index] = facts.Public(item)
	}
	value.Limitations = append([]string{}, value.Limitations...)
	for index, item := range value.Limitations {
		value.Limitations[index] = facts.Public(item)
	}
	return value
}

func publicPublication(value governance.RecapWriteResult) governance.RecapWriteResult {
	if value.Maintenance == nil {
		return value
	}
	maintenance := *value.Maintenance
	maintenance.Basis = facts.Public(maintenance.Basis)
	maintenance.Warnings = append([]string{}, maintenance.Warnings...)
	for index, item := range maintenance.Warnings {
		maintenance.Warnings[index] = facts.Public(item)
	}
	maintenance.Preserved = append([]string{}, maintenance.Preserved...)
	for index, item := range maintenance.Preserved {
		maintenance.Preserved[index] = facts.Public(item)
	}
	maintenance.Planned = append([]governance.InitFileResult{}, maintenance.Planned...)
	for index, item := range maintenance.Planned {
		item.Path = facts.Public(item.Path)
		item.Action = facts.Public(item.Action)
		maintenance.Planned[index] = item
	}
	maintenance.Applied = append([]governance.InitFileResult{}, maintenance.Applied...)
	for index, item := range maintenance.Applied {
		item.Path = facts.Public(item.Path)
		item.Action = facts.Public(item.Action)
		maintenance.Applied[index] = item
	}
	value.Maintenance = &maintenance
	return value
}
func document(value Result) facts.Document {
	result := facts.Document{Day: value.LocalDay, ValidationStatus: value.Validation.Status, AuditStatus: value.Audit.Status, Scores: value.Audit.Scores, Failures: []facts.Issue{}, Blocking: []facts.Issue{}, Warnings: []facts.Issue{}}
	for _, item := range value.Validation.Findings {
		result.Failures = append(result.Failures, facts.Issue{Code: item.Code, Path: item.Path, Message: item.Message})
	}
	for _, item := range value.Audit.BlockingIssues {
		result.Blocking = append(result.Blocking, facts.Issue{Code: item.Code, Path: item.Path, Message: item.Message})
	}
	for _, item := range value.Audit.Warnings {
		result.Warnings = append(result.Warnings, facts.Issue{Code: item.Code, Path: item.Path, Message: item.Message})
	}
	return result
}

func Recap(ctx context.Context, root string, options Options) (result Result, returned error) {
	result = Result{Format: "tenetora-go-project-recap-v1", Status: "error", ReadOnly: !options.Write, Written: []string{}, QualityExitCode: 2, ExitCode: 2}
	if options.Now.IsZero() {
		return result, errors.New("recap requires one explicit observation clock")
	}
	result.LocalDay = options.Now.Format("2006-01-02")
	result.ObservedAt = options.Now.Format(time.RFC3339Nano)
	store, err := governance.OpenRecapStore(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	var session *governance.RecapWriteSession
	if options.Write {
		session, err = governance.BeginRecapWrite(ctx, store, options.Now)
		if session != nil {
			defer session.Close()
			value := session.Outcome()
			result.WriteResult = &value
		}
		if err != nil {
			return result, err
		}
	}
	// Exactly one shared evaluation: do not reconstruct validation, invoke its
	// old Python collector, or execute evidence-discovered project commands.
	observed, err := audit.Audit(ctx, store, audit.Options{Now: options.Now})
	result.Audit = publicAudit(observed)
	result.Validation = result.Audit.Validation
	if err != nil {
		return result, err
	}
	result.Status, result.QualityExitCode = observed.Status, 0
	if observed.Incomplete || observed.Status == "blocked" || observed.Validation.ExitCode == 2 {
		result.Status, result.QualityExitCode = "blocked", 2
	} else if observed.Status == "fail" || observed.Validation.ExitCode != 0 {
		result.Status, result.QualityExitCode = "fail", 1
	}
	result.ExitCode = result.QualityExitCode
	result.document, err = facts.Normalize(document(result))
	if err != nil {
		result.Status, result.ExitCode = "error", 2
		return result, err
	}
	if !options.Write {
		return result, nil
	}
	publication, err := session.Record(ctx, result.document)
	publication = publicPublication(publication)
	result.WriteResult = &publication
	result.Written = append([]string{}, publication.Written...)
	if err != nil {
		result.Status, result.ExitCode = "write-error", 2
		return result, err
	}
	if publication.Maintenance != nil && publication.Maintenance.Status == "partial" {
		result.Status = "maintenance-pending"
		if result.ExitCode == 0 {
			result.ExitCode = 2
		}
	}
	return result, nil
}

func Markdown(result Result) ([]byte, error) { return facts.Markdown(result.document) }

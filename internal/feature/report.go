package feature

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

type ReportRequest struct {
	Feature, Task, File string
	Actor               alignment.Identity
}

var heading = lazypattern.New(`^\s*#{2,}\s+(.+?)\s*$`)
var reportLevel = lazypattern.New(`(?i)^\s*(?:evidence[_ -]?level|证据等级)\s*[:：]\s*(\S+)\s*$`)
var reportMode = lazypattern.New(`(?i)^\s*(?:evidence[_ -]?mode|证据模式)\s*[:：]\s*(\S+)\s*$`)
var reportFile = lazypattern.New("^\\s*[-*]\\s+`?([^`]+?)`?\\s*$")

func ParseReportMetadata(text string) ([]string, string, string, error) {
	files := []string{}
	inFiles := false
	grade, evidenceMode := "", ""
	if err := textpolicy.Content(text, strictjson.MaxBytes); err != nil {
		return nil, "", "", err
	}
	for _, line := range strings.Split(text, "\n") {
		if match := heading.FindStringSubmatch(line); match != nil {
			title := strings.ToLower(strings.TrimSpace(match[1]))
			inFiles = oneOf(title, "changed files", "changed-files", "修改文件", "变更文件")
			continue
		}
		if match := reportLevel.FindStringSubmatch(line); match != nil {
			grade = strings.ToUpper(match[1])
		}
		if match := reportMode.FindStringSubmatch(line); match != nil {
			evidenceMode = strings.ToLower(match[1])
		}
		if inFiles {
			if match := reportFile.FindStringSubmatch(line); match != nil {
				files = append(files, strings.TrimSpace(match[1]))
			}
		}
	}
	if grade != "" && !level(grade) || evidenceMode != "" && !mode(evidenceMode) {
		return nil, "", "", errors.New("report evidence declarations are invalid")
	}
	normal, err := paths(files, true)
	return normal, grade, evidenceMode, err
}
func relativeInput(root, path string) (string, error) {
	if filepath.IsAbs(path) {
		absolute, err := filepath.Abs(root)
		if err != nil {
			return "", err
		}
		path, err = filepath.Rel(absolute, path)
		if err != nil {
			return "", err
		}
	}
	normal, err := paths([]string{path}, true)
	if err != nil {
		return "", err
	}
	return normal[0], nil
}
func ImportReport(ctx context.Context, root string, request ReportRequest, now time.Time) (Result, error) {
	value := result("task-report-invalid")
	if !actorValid(request.Actor) {
		return value, errors.New("feature actor is invalid")
	}
	path, err := relativeInput(root, request.File)
	if err != nil {
		return value, err
	}
	store, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if err != nil {
		return value, err
	}
	guard, err := inputguard.Scan([]inputguard.Input{{Source: "feature-implementation-report", Text: string(raw)}})
	if err != nil {
		return value, err
	}
	if len(guard.Findings) > 0 {
		value.Code = "report-untrusted-input"
		return value, nil
	}
	files, grade, evidenceMode, err := ParseReportMetadata(string(raw))
	if err != nil {
		return value, err
	}
	release, err := beginMutation(ctx, store)
	if err != nil {
		return value, err
	}
	defer release()
	state, digest, err := load(ctx, store)
	if err != nil {
		return value, err
	}
	updated := clone(state)
	f, task, err := selectTask(&updated, request.Feature, request.Task)
	if err != nil {
		return value, err
	}
	if task.Report == nil || task.Report.SHA256 != hash(raw) || task.Report.Path != path {
		task.Reviews = map[string]CriterionReview{}
	}
	task.Report = &ImplementationReport{Reference: Reference{path, hash(raw)}, Files: files, Level: grade, Mode: evidenceMode}
	task.Status = "awaiting-acceptance"
	f.UpdatedAt = now
	committed, err := commit(ctx, store, state, digest, updated, request.Actor, "report", request.Feature, request.Task, now)
	if err != nil {
		return publicationFailure(value, err, request.Feature, request.Task), err
	}
	value.Status, value.Code, value.Revision = "pass", "task-report-imported", committed.Revision
	value.Task = task
	value.Warnings = append(value.Warnings, project(ctx, root, store, committed)...)
	return value, nil
}
func sameFiles(left, right []string) bool { return slices.Equal(left, right) }

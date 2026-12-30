package feature

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const reviewAssurance = "recorded-review-assertion; reviewer kind is declared, not authenticated"

type CriterionReviewRequest struct {
	Feature, Task, Criterion, File, Outcome, ReviewerKind string
	Actor                                                 alignment.Identity
}

func ReviewCriterion(ctx context.Context, root string, request CriterionReviewRequest, now time.Time) (Result, error) {
	value := result("criterion-review-invalid")
	if !actorValid(request.Actor) || !oneOf(request.Outcome, "accepted", "rejected", "unverified") || !oneOf(request.ReviewerKind, "human", "agent", "unknown") {
		return value, errors.New("criterion review actor or declarations are invalid")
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
	declared := false
	if task.Contract != nil {
		for _, criterion := range task.Contract.Criteria {
			declared = declared || criterion.ID == request.Criterion && criterion.Kind == "review"
		}
	}
	if !declared {
		value.Code = "criterion-review-not-declared"
		return value, nil
	}
	run, err := readRun(ctx, root, store, *f, *task)
	if err != nil || run.Status != "passed" || run.ExitCode != 0 {
		value.Code = "criterion-review-execution-required"
		return value, nil
	}
	if err := validateExecution(ctx, root, run, run.Command, run.Main); err != nil {
		return value, err
	}
	if inScope(path, run.Subject.Scope) {
		value.Code = "criterion-review-overlaps-implementation"
		return value, nil
	}
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if err != nil {
		return value, err
	}
	scan, err := inputguard.Scan([]inputguard.Input{{Source: "feature-criterion-review", Text: string(raw)}})
	if err != nil {
		return value, err
	}
	if len(scan.Findings) > 0 {
		value.Code = "criterion-review-untrusted-input"
		return value, nil
	}
	implementationSHA := ""
	if task.Report != nil {
		implementationSHA = task.Report.SHA256
	}
	task.Reviews[request.Criterion] = CriterionReview{Report: Reference{path, hash(raw)}, Outcome: request.Outcome, ReviewerKind: request.ReviewerKind, ContractSHA256: ContractDigest(*task), Run: *task.Run, ImplementationReportSHA256: implementationSHA, Assurance: reviewAssurance}
	if task.Status == "completed" {
		task.Status = "awaiting-acceptance"
		task.Outcome = "reopened"
	}
	f.UpdatedAt = now
	committed, err := commit(ctx, store, state, digest, updated, request.Actor, "criterion-review", request.Feature, request.Task, now)
	if err != nil {
		return publicationFailure(value, err, request.Feature, request.Task), err
	}
	value.Status, value.Code, value.Revision = "pass", "criterion-review-recorded", committed.Revision
	value.Task = task
	value.Warnings = append(value.Warnings, project(ctx, root, store, committed)...)
	return value, nil
}
func validateCriterionReview(ctx context.Context, root string, store *safeio.Store, task Task, criterion Criterion, run CheckRun) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	review, ok := task.Reviews[criterion.ID]
	implementationSHA := ""
	if task.Report != nil {
		implementationSHA = task.Report.SHA256
	}
	if !ok || review.Assurance != reviewAssurance || !oneOf(review.ReviewerKind, "human", "agent", "unknown") || review.Outcome != "accepted" || review.ContractSHA256 != ContractDigest(task) || task.Run == nil || review.Run != *task.Run || review.ImplementationReportSHA256 != implementationSHA || inScope(review.Report.Path, run.Subject.Scope) {
		return errors.New("explicit criterion review is missing, rejected or stale")
	}
	if _, err := paths([]string{review.Report.Path}, true); err != nil {
		return err
	}
	raw, err := store.ReadFile(review.Report.Path, strictjson.MaxBytes)
	if err != nil || hash(raw) != review.Report.SHA256 {
		return errors.New("criterion review report bytes changed")
	}
	return nil
}

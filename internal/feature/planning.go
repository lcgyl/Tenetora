package feature

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type StartRequest struct {
	ID, Title    string
	AllowedPaths []string
	Actor        alignment.Identity
}
type AddRequest struct {
	Feature, ID, Title, Scope, Level, Mode string
	DependsOn, AllowedPaths                []string
	Actor                                  alignment.Identity
}
type ContractRequest struct {
	Feature, Task                  string
	Contract                       Contract
	ArtifactPaths, Checks, Reviews []string
	Reset                          bool
	Actor                          alignment.Identity
}

func newTask(id, title, scope, level, mode, head string, allowed, dependencies []string) Task {
	return Task{ID: id, Title: title, Scope: scope, EvidenceLevel: level, EvidenceMode: mode, BaseHead: head, AllowedPaths: slices.Clone(allowed), DependsOn: slices.Clone(dependencies), Status: "planned", Outcome: "unlabeled", Reviews: map[string]CriterionReview{}}
}
func actorValid(actor alignment.Identity) bool {
	return alignment.ValidateClaimIdentity(actor) == nil
}
func Start(ctx context.Context, root string, request StartRequest, now time.Time) (Result, error) {
	result := result("feature-operation-invalid")
	if !slugPattern.MatchString(request.ID) || !actorValid(request.Actor) {
		return result, errors.New("feature id or actor is invalid")
	}
	title := strings.TrimSpace(request.Title)
	if title == "" {
		title = strings.ReplaceAll(request.ID, "-", " ")
	}
	if !text(title, 2048) {
		return result, errors.New("feature title is invalid")
	}
	allowed, err := source.NormalizeContentScope(request.AllowedPaths)
	if err != nil {
		return result, err
	}
	changes, err := source.CaptureFeatureChanges(ctx, root, "")
	if err != nil {
		return result, err
	}
	store, err := open(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	release, err := beginMutation(ctx, store)
	if err != nil {
		return result, err
	}
	defer release()
	state, digest, err := load(ctx, store)
	if err != nil {
		return result, err
	}
	if feature, _ := selectFeature(&state, request.ID); feature != nil {
		if request.Title != "" && strings.TrimSpace(request.Title) != feature.Title || len(request.AllowedPaths) > 0 && !slices.Equal(allowed, feature.Tasks[0].AllowedPaths) {
			return result, errors.New("existing feature differs from the requested start")
		}
		repaired, warnings := repairDocuments(ctx, store, state, feature.Package)
		if repaired {
			result.Status, result.Code, result.Revision = "pass", "feature-documents-recovered", state.Revision
			result.Feature = feature
			result.Warnings = warnings
			result.Warnings = append(result.Warnings, project(ctx, root, store, state)...)
			return result, nil
		}
		result.Warnings = warnings
		return result, errors.New("feature already exists; present authored documents were preserved")
	}
	packagePath := "docs/features/" + request.ID
	if _, err := store.EntryKind(packagePath); !errors.Is(err, fs.ErrNotExist) {
		return result, errors.New("feature package already exists or is unsafe; preserve authored content")
	}
	updated := clone(state)
	f := Feature{ID: request.ID, Title: title, Package: packagePath, PlanApproval: "unrecorded", Tasks: []Task{newTask("T01", title+" implementation", "cross", "L1", "static", changes.Head, allowed, []string{})}, Status: "planned", CreatedAt: now, UpdatedAt: now}
	updated.Features = append(updated.Features, f)
	if err := addDocuments(&updated, f, ""); err != nil {
		return result, err
	}
	updated.UpdatedAt = now
	if err := validateState(updated, store.Fingerprint()); err != nil {
		return result, err
	}

	committed, err := commit(ctx, store, state, digest, updated, request.Actor, "start", request.ID, "", now)
	if err != nil {
		return publicationFailure(result, err, request.ID, ""), err
	}
	result.Status, result.Code, result.Revision = "pass", "feature-started", committed.Revision
	result.Feature = &committed.Features[len(committed.Features)-1]
	_, warnings := repairDocuments(ctx, store, committed, packagePath)
	result.Warnings = append(result.Warnings, warnings...)
	if len(warnings) == 0 {
		result.Warnings = append(result.Warnings, project(ctx, root, store, committed)...)
	}
	return result, nil
}
func AddTask(ctx context.Context, root string, request AddRequest, now time.Time) (Result, error) {
	result := result("feature-operation-invalid")
	if !slugPattern.MatchString(request.Feature) || !taskPattern.MatchString(request.ID) || !actorValid(request.Actor) || !oneOf(request.Scope, "backend", "frontend", "cross") || !level(request.Level) || !mode(request.Mode) {
		return result, errors.New("feature task request is invalid")
	}
	title := strings.TrimSpace(request.Title)
	if title == "" {
		title = request.ID
	}
	allowed, err := source.NormalizeContentScope(request.AllowedPaths)
	if err != nil || !text(title, 2048) {
		return result, errors.New("feature task scope or title is invalid")
	}
	changes, err := source.CaptureFeatureChanges(ctx, root, "")
	if err != nil {
		return result, err
	}
	store, err := open(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	release, err := beginMutation(ctx, store)
	if err != nil {
		return result, err
	}
	defer release()
	state, digest, err := load(ctx, store)
	if err != nil {
		return result, err
	}
	updated := clone(state)
	f, err := selectFeature(&updated, request.Feature)
	if err != nil {
		return result, err
	}
	for _, existing := range f.Tasks {
		if existing.ID == request.ID {
			if request.Title != "" && title != existing.Title || request.Scope != existing.Scope || request.Level != existing.EvidenceLevel || request.Mode != existing.EvidenceMode || len(request.AllowedPaths) > 0 && !slices.Equal(allowed, existing.AllowedPaths) || len(request.DependsOn) > 0 && !slices.Equal(request.DependsOn, existing.DependsOn) {
				return result, errors.New("existing task differs from the requested addition")
			}
			repaired, warnings := repairDocuments(ctx, store, state, f.Package+"/"+request.ID+"-task.md")
			if repaired {
				copy := existing
				result.Status, result.Code, result.Revision = "pass", "task-document-recovered", state.Revision
				result.Task = &copy
				result.Warnings = warnings
				result.Warnings = append(result.Warnings, project(ctx, root, store, state)...)
				return result, nil
			}
			result.Warnings = warnings
			return result, errors.New("feature task already exists; present authored document was preserved")
		}
	}
	dependencies := slices.Clone(request.DependsOn)
	if dependencies == nil {
		dependencies = []string{}
	}
	f.Tasks = append(f.Tasks, newTask(request.ID, title, request.Scope, request.Level, request.Mode, changes.Head, allowed, dependencies))
	if err := addDocuments(&updated, *f, request.ID); err != nil {
		return result, err
	}
	f.UpdatedAt = now
	f.Status = AggregateStatus(f.Tasks)
	updated.UpdatedAt = now
	if err := validateState(updated, store.Fingerprint()); err != nil {
		return result, err
	}
	path := f.Package + "/" + request.ID + "-task.md"
	if _, err := store.EntryKind(path); !errors.Is(err, fs.ErrNotExist) {
		return result, errors.New("task document exists or is unsafe")
	}
	committed, err := commit(ctx, store, state, digest, updated, request.Actor, "task-add", request.Feature, request.ID, now)
	if err != nil {
		return publicationFailure(result, err, request.Feature, request.ID), err
	}
	result.Status, result.Code, result.Revision = "pass", "task-added", committed.Revision
	result.Task = &f.Tasks[len(f.Tasks)-1]
	_, warnings := repairDocuments(ctx, store, committed, path)
	result.Warnings = append(result.Warnings, warnings...)
	if len(warnings) == 0 {
		result.Warnings = append(result.Warnings, project(ctx, root, store, committed)...)
	}
	return result, nil
}
func FreezeContract(ctx context.Context, root string, request ContractRequest, now time.Time) (Result, error) {
	result := result("feature-operation-invalid")
	if !actorValid(request.Actor) {
		return result, errors.New("feature actor is invalid")
	}
	store, err := open(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	release, err := beginMutation(ctx, store)
	if err != nil {
		return result, err
	}
	defer release()
	state, digest, err := load(ctx, store)
	if err != nil {
		return result, err
	}
	updated := clone(state)
	f, task, err := selectTask(&updated, request.Feature, request.Task)
	if err != nil {
		return result, err
	}
	if (task.Run != nil || task.Status == "completed") && !request.Reset {
		result.Code = "task-contract-locked"
		return result, nil
	}
	contract := request.Contract
	contract.Deliverable = strings.TrimSpace(contract.Deliverable)
	contract.Timebox = strings.TrimSpace(contract.Timebox)
	contract.Rationale = strings.TrimSpace(contract.Rationale)
	contract.Acceptance = slices.Clone(contract.Acceptance)
	for i := range contract.Acceptance {
		contract.Acceptance[i] = strings.TrimSpace(contract.Acceptance[i])
	}
	contract.Criteria, err = FreezeCriteria(contract.Acceptance, contract.Command, request.Checks, request.Reviews)
	if err != nil {
		return result, err
	}
	artifactPaths, err := paths(request.ArtifactPaths, false)
	if err != nil {
		return result, err
	}
	contract.Artifacts = []Artifact{}
	for _, path := range artifactPaths {
		raw, err := store.ReadFile(path, 16*strictjson.MaxBytes)
		if err != nil {
			return result, err
		}
		contract.Artifacts = append(contract.Artifacts, Artifact{path, hash(raw)})
	}
	if err := validateContract(&contract); err != nil {
		return result, err
	}
	if request.Reset {
		task.Epoch++
		task.Run, task.Report = nil, nil
		task.Claim, task.VerificationCommand = "", ""
		task.DurationMS = 0
		task.Status, task.Outcome = "planned", "reopened"
		task.Reviews = map[string]CriterionReview{}
	}
	task.Contract = &contract
	f.UpdatedAt = now
	f.Status = AggregateStatus(f.Tasks)
	action := "task-contract"
	if request.Reset {
		action = "task-contract-reset"
	}
	committed, err := commit(ctx, store, state, digest, updated, request.Actor, action, request.Feature, request.Task, now)
	if err != nil {
		return publicationFailure(result, err, request.Feature, request.Task), err
	}
	result.Status, result.Code, result.Revision = "pass", "task-contract-frozen", committed.Revision
	result.Task = task
	result.Warnings = append(result.Warnings, project(ctx, root, store, committed)...)
	return result, nil
}

const statusStart = "<!-- delivery-status:start -->"
const statusEnd = "<!-- delivery-status:end -->"

func managed(body string) string { return statusStart + "\n" + body + "\n" + statusEnd }
func taskDocument(task Task) string {
	return fmt.Sprintf("# %s: %s\n\n## Status\n\n%s\n\n## Scope\n\n%s\n\n## Depends On\n\n%s\n\n## Specific Deliverable\n\n## Frozen Contract\n\n## Verification\n\n## Acceptance\n\n", task.ID, task.Title, managed("Current status: planned"), task.Scope, strings.Join(task.DependsOn, ", "))
}

// ReplaceManaged changes exactly one owned marker block and retains every
// byte outside it. Missing/repeated/reversed markers remain authored content.
func ReplaceManaged(text, body string) (string, bool) {
	if strings.Count(text, statusStart) != 1 || strings.Count(text, statusEnd) != 1 {
		return text, false
	}
	start, end := strings.Index(text, statusStart), strings.Index(text, statusEnd)
	if end < start {
		return text, false
	}
	return text[:start] + managed(body) + text[end+len(statusEnd):], true
}

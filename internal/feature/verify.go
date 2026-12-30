package feature

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

type VerifyRequest struct {
	Feature, Task, Claim, Command, Outcome string
	Actor                                  alignment.Identity
}
type Validity struct {
	Status  string `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func invalid(code, message string) Validity {
	return Validity{Status: "fail", Code: code, Message: message}
}

type taskEvidence struct {
	Run   CheckRun
	Claim claim.RepositoryEvidence
}

func validateTask(ctx context.Context, root string, store *safeio.Store, feature Feature, task Task, id, command string, inventory bool) (Validity, taskEvidence) {
	facts := taskEvidence{}
	if task.Contract == nil || validateContract(task.Contract) != nil {
		return invalid("task-contract-incomplete", "Freeze an explicit complete task contract."), facts
	}
	if command != task.Contract.Command || !claimPattern.MatchString(id) {
		return invalid("task-command-or-claim-invalid", "A native claim and the exact frozen command are required."), facts
	}
	if err := artifacts(store, task); err != nil {
		return invalid("task-contract-artifact-stale", err.Error()), facts
	}
	if task.Report == nil {
		return invalid("task-report-required", "Import a report before acceptance."), facts
	}
	raw, err := store.ReadFile(task.Report.Path, strictjson.MaxBytes)
	if err != nil || hash(raw) != task.Report.SHA256 {
		return invalid("report-changed", "Imported report bytes are missing, redirected or changed."), facts
	}
	for _, path := range task.Report.Files {
		if !inScope(path, task.AllowedPaths) {
			return invalid("task-scope-invalid", "Report files exceed the frozen task scope."), facts
		}
	}
	run, err := readRun(ctx, root, store, feature, task)
	if err != nil {
		return invalid("task-execution-invalid", err.Error()), facts
	}
	facts.Run = run
	if !sameFiles(run.Files, task.Report.Files) || run.Status != "passed" || run.ExitCode != 0 || run.Main.Status != "passed" || run.Main.ExitCode != 0 {
		return invalid("task-execution-invalid", "Report file set differs from a successful observed task check."), facts
	}
	if run.Level != task.Report.Level || run.Mode != task.Report.Mode || run.Level < task.EvidenceLevel || task.EvidenceMode != "mixed" && run.Mode != task.EvidenceMode {
		return invalid("task-evidence-insufficient", "Report/check evidence declarations do not meet the frozen requirement."), facts
	}
	if err := validateExecution(ctx, root, run, run.Command, run.Main); err != nil {
		return invalid("task-execution-invalid", err.Error()), facts
	}
	for i, item := range run.Criteria {
		criterion := task.Contract.Criteria[i]
		if item.ID != criterion.ID || item.Kind != criterion.Kind || item.Command != criterion.Command {
			return invalid("task-criteria-not-covered", "Recorded criteria differ from the frozen mapping."), facts
		}
		switch criterion.Kind {
		case "check":
			if item.Execution == nil || item.Status != "passed" || item.Execution.Status != "passed" || item.Execution.ExitCode != 0 {
				return invalid("task-criteria-not-covered", "An explicit criterion check is missing or failed."), facts
			}
			if item.Command == run.Command && item.Execution.ExecutionReceipt != run.Main.ExecutionReceipt {
				return invalid("task-criteria-not-covered", "Main-check criterion references another execution."), facts
			}
			if err := validateExecution(ctx, root, run, item.Command, *item.Execution); err != nil {
				return invalid("task-criteria-not-covered", err.Error()), facts
			}
		case "review":
			if err := validateCriterionReview(ctx, root, store, task, criterion, run); err != nil {
				return invalid("task-criteria-not-covered", err.Error()), facts
			}
		default:
			return invalid("task-criteria-not-covered", "Required criterion has no explicit check or review mapping."), facts
		}
	}
	e, err := claim.ReadRepositoryEvidence(ctx, root, id, command, false)
	if err != nil {
		return invalid("task-claim-invalid", err.Error()), facts
	}
	facts.Claim = e
	if e.ClaimSequence <= task.ResetSequence {
		return invalid("claim-predates-contract-reset", "Record a fresh native claim after the explicit contract reset."), facts
	}
	for _, scope := range run.Subject.Scope {
		if !inScope(scope, e.Scope) {
			return invalid("claim-scope-uncovered", "Claim scope does not cover implementation and explicit contract artifacts."), facts
		}
	}
	if run.Subject.ProjectSHA256 != e.RootSHA256 {
		return invalid("claim-root-mismatch", "Claim belongs to another project."), facts
	}
	for path, entry := range run.Subject.Entries {
		actual, ok := e.Snapshot.Entries[path]
		if (!ok && entry.Kind != "missing") || ok && actual != entry {
			return invalid("claim-subject-mismatch", "Claim does not describe the original checked source."), facts
		}
	}
	if inventory {
		if validity := taskInventory(ctx, root, feature, task); validity.Status != "pass" {
			return validity, facts
		}
	}
	return Validity{Status: "pass", Code: "task-evidence-valid", Message: "Original execution, contract, report and covering native claim agree."}, facts
}
func Verify(ctx context.Context, root string, request VerifyRequest, now time.Time) (Result, error) {
	return verifyWithCheckpoint(ctx, root, request, now, nil)
}
func verifyWithCheckpoint(ctx context.Context, root string, request VerifyRequest, now time.Time, checkpoint func() error) (Result, error) {
	return verifyWithCheckpoints(ctx, root, request, now, checkpoint, nil)
}
func verifyWithCheckpoints(ctx context.Context, root string, request VerifyRequest, now time.Time, checkpoint, beforeCandidate func() error) (Result, error) {
	value := result("task-verification-invalid")
	if !actorValid(request.Actor) || !oneOf(request.Outcome, "accepted", "reopened", "rejected", "unknown", "unlabeled") {
		return value, errors.New("feature actor or outcome is invalid")
	}
	store, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	state, digest, err := loadForMutation(ctx, store)
	if err != nil {
		return value, err
	}
	updated := clone(state)
	f, task, err := selectTask(&updated, request.Feature, request.Task)
	if err != nil {
		return value, err
	}
	if task.Status != "awaiting-acceptance" || task.Report == nil {
		value.Code = "task-report-required"
		return value, nil
	}
	if valid := dependencyValidity(ctx, root, store, *f, *task, map[string]Validity{}, map[string]bool{}); valid.Status != "pass" {
		value.Code = valid.Code
		value.Warnings = append(value.Warnings, valid.Message)
		return value, nil
	}
	related, scope, err := relatedTasks(*f, *task)
	if err != nil {
		return value, err
	}
	initial, err := source.CaptureWorktreeContext(ctx, root, scope, scope)
	if err != nil {
		return value, err
	}
	valid, facts := validateTask(ctx, root, store, *f, *task, request.Claim, request.Command, true)
	if valid.Status != "pass" {
		value.Code = valid.Code
		value.Warnings = append(value.Warnings, valid.Message)
		return value, nil
	}
	// Repeat the consumer after the potentially slower dependency/inventory
	// reads. State CAS below prevents concurrent contract/report mutation.
	latest, e := claim.ReadRepositoryEvidence(ctx, root, request.Claim, request.Command, false)
	if e != nil || latest.EvidenceSHA256 != facts.Claim.EvidenceSHA256 || latest.Fence != facts.Claim.Fence {
		value.Code = "task-evidence-changed"
		return value, nil
	}
	task.Claim, task.VerificationCommand, task.Outcome, task.DurationMS = request.Claim, request.Command, request.Outcome, facts.Run.DurationMS
	task.Status = "awaiting-acceptance"
	if request.Outcome == "accepted" {
		task.Status = "completed"
	} else if request.Outcome == "rejected" {
		task.Status = "blocked"
	}
	f.UpdatedAt = now
	if checkpoint != nil {
		if err := checkpoint(); err != nil {
			return value, err
		}
	}
	release, err := beginMutation(ctx, store)
	if err != nil {
		return value, err
	}
	defer release()
	// Recheck ancestor authority and original artifacts, then the combined
	// implementation/contract source. Scope stays limited to this task and its
	// declared ancestors; unrelated tasks/sessions do not become prerequisites.
	consumed := []claim.RepositoryEvidence{}
	for _, prior := range related {
		proof, command := prior.Claim, prior.VerificationCommand
		if prior.ID == task.ID {
			proof, command = request.Claim, request.Command
		}
		valid, checkedFacts := validateTask(ctx, root, store, *f, prior, proof, command, prior.ID == task.ID)
		if valid.Status != "pass" {
			value.Code = "task-evidence-changed"
			value.Warnings = append(value.Warnings, valid.Code)
			return value, nil
		}
		consumed = append(consumed, checkedFacts.Claim)
		if err := referenceFence(store, prior); err != nil {
			value.Code = "task-evidence-changed"
			return value, nil
		}
	}
	final, err := source.CaptureWorktreeContext(ctx, root, scope, scope)
	if err != nil {
		return value, err
	}
	if final.Fingerprint != initial.Fingerprint {
		value.Code = "task-evidence-changed"
		return value, nil
	}
	// Keep the production late mutable-authority fence outside the journal
	// callback (claim/alignment locks precede history). The callback below
	// matches the exact consumed history and rechecks immutable artifacts;
	// it must not call a lock-acquiring authority reader in reverse order.
	for _, evidence := range consumed {
		if err := claim.ValidateRepositoryArtifacts(ctx, root, evidence.RecordID, evidence.EvidenceSHA256); err != nil {
			return value, err
		}
	}
	if beforeCandidate != nil {
		if err := beforeCandidate(); err != nil {
			return value, err
		}
	}
	var committed State
	err = claim.WithRepositoryEvidenceAuthority(ctx, root, consumed, func(validateAuthority func(history.Snapshot, time.Time) error) error {
		var err error
		committed, err = commitChecked(ctx, store, state, digest, updated, request.Actor, "verify", request.Feature, request.Task, now, func(journal history.Snapshot) error {
			fence := claim.GitHistoryFingerprint(journal)
			for _, evidence := range consumed {
				if evidence.Fence != fence {
					return errors.New("consumed task/ancestor history changed before acceptance candidate")
				}
				if err := claim.ValidateRepositoryImmutableSnapshot(ctx, store, root, evidence.RecordID, evidence.EvidenceSHA256, journal); err != nil {
					return err
				}
			}
			for _, prior := range related {
				if err := referenceFence(store, prior); err != nil {
					return err
				}
				run, err := readRun(ctx, root, store, *f, prior)
				if err != nil {
					return err
				}
				executions := []verification.Result{run.Main}
				for _, criterion := range run.Criteria {
					if criterion.Execution != nil {
						executions = append(executions, *criterion.Execution)
					}
				}
				for _, execution := range executions {
					observed, err := verification.ReadObservedSnapshot(ctx, store, root, run.OwnerID, execution.ExecutionReceipt, journal)
					if err != nil || observed.Body.SourceFingerprint != run.Subject.Fingerprint {
						return errors.New("original task execution/source changed at acceptance candidate")
					}
				}
			}
			current, err := source.CaptureWorktreeContext(ctx, root, scope, scope)
			if err != nil {
				return err
			}
			if current.Fingerprint != initial.Fingerprint {
				return errors.New("combined task/ancestor source changed at acceptance candidate")
			}
			if validity := taskInventory(ctx, root, *f, *task); validity.Status != "pass" {
				return errors.New(validity.Code)
			}
			return validateAuthority(journal, time.Now().UTC())
		})
		return err
	})
	if err != nil {
		return publicationFailure(value, err, request.Feature, request.Task), err
	}
	value.Status, value.Code, value.Revision = "pass", "task-verification-recorded", committed.Revision
	value.Task = task
	value.Warnings = append(value.Warnings, project(ctx, root, store, committed)...)
	attachDeliveryObservation(ctx, store, committed, "verify", request.Feature, request.Task, &facts.Run, &value)
	return value, nil
}

func relatedTasks(f Feature, task Task) ([]Task, []string, error) {
	byID := map[string]Task{}
	for _, item := range f.Tasks {
		byID[item.ID] = item
	}
	seen := map[string]bool{}
	related := []Task{}
	scope := []string{}
	var visit func(Task, int) error
	visit = func(item Task, depth int) error {
		if depth >= 128 {
			return errors.New("feature ancestor depth exceeded")
		}
		if seen[item.ID] {
			return nil
		}
		seen[item.ID] = true
		for _, id := range item.DependsOn {
			prior, ok := byID[id]
			if !ok {
				return errors.New("feature ancestor missing")
			}
			if err := visit(prior, depth+1); err != nil {
				return err
			}
		}
		if item.Report == nil {
			return errors.New("feature ancestor report missing")
		}
		subjects, err := subjects(item, item.Report.Files)
		if err != nil {
			return err
		}
		scope = append(scope, subjects...)
		related = append(related, item)
		return nil
	}
	if err := visit(task, 0); err != nil {
		return nil, nil, err
	}
	scope = canonicalFiles(scope)
	normalized, err := source.NormalizeContentScope(scope)
	return related, normalized, err
}
func referenceFence(store *safeio.Store, task Task) error {
	if task.Run == nil || task.Report == nil {
		return errors.New("task original references are missing")
	}
	references := []Reference{*task.Run, task.Report.Reference}
	for _, criterion := range task.Contract.Criteria {
		if criterion.Kind == "review" {
			review, ok := task.Reviews[criterion.ID]
			if !ok {
				return errors.New("criterion review missing")
			}
			references = append(references, review.Report)
		}
	}
	for _, reference := range references {
		raw, err := store.ReadFile(reference.Path, strictjson.MaxBytes)
		if err != nil || hash(raw) != reference.SHA256 {
			return errors.New("task original reference changed at final boundary")
		}
	}
	return artifacts(store, task)
}
func dependencyValidity(ctx context.Context, root string, store *safeio.Store, f Feature, task Task, cache map[string]Validity, visiting map[string]bool) Validity {
	if len(visiting) >= 128 || visiting[task.ID] {
		return invalid("task-dependency-invalid", "Dependency cycle or depth limit.")
	}
	visiting[task.ID] = true
	defer delete(visiting, task.ID)
	for _, id := range task.DependsOn {
		var upstream *Task
		for i := range f.Tasks {
			if f.Tasks[i].ID == id {
				upstream = &f.Tasks[i]
				break
			}
		}
		if upstream == nil || upstream.Status != "completed" {
			return invalid("task-dependency-incomplete", "A declared ancestor has not been accepted.")
		}
		valid, ok := cache[id]
		if !ok {
			valid = dependencyValidity(ctx, root, store, f, *upstream, cache, visiting)
			if valid.Status == "pass" {
				valid, _ = validateTask(ctx, root, store, f, *upstream, upstream.Claim, upstream.VerificationCommand, false)
			}
			cache[id] = valid
		}
		if valid.Status != "pass" {
			return invalid("task-dependency-invalid", "Ancestor "+id+" is no longer valid: "+valid.Code)
		}
	}
	return Validity{Status: "pass", Code: "task-dependencies-valid"}
}

func taskInventory(ctx context.Context, root string, feature Feature, task Task) Validity {
	changed, err := source.CaptureFeatureChanges(ctx, root, task.BaseHead)
	if err != nil {
		return invalid("task-scope-unavailable", err.Error())
	}
	pending := []string{}
	for _, path := range changed.Paths {
		if !inScope(path, task.AllowedPaths) || path == task.Report.Path || strings.HasPrefix(path, ".tenetora/state/") || strings.HasPrefix(path, ".tenetora/.cache/") || strings.HasPrefix(path, feature.Package+"/") {
			continue
		}
		reviewArtifact := false
		for _, review := range task.Reviews {
			if path == review.Report.Path {
				reviewArtifact = true
				break
			}
		}
		if !reviewArtifact {
			pending = append(pending, path)
		}
	}
	for _, path := range task.Report.Files {
		if !slices.Contains(pending, path) {
			return invalid("task-scope-mismatch", "Report lists a file absent from the actual current/base-to-HEAD change inventory.")
		}
	}
	for _, path := range pending {
		if !slices.Contains(task.Report.Files, path) {
			return invalid("task-unreported-files", "Actual task-scope changes include an unreported file.")
		}
	}
	return Validity{Status: "pass", Code: "task-inventory-valid"}
}

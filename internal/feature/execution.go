package feature

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/evidence"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
	"github.com/lcgyl/tenetora/internal/verification"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

type CheckRequest struct {
	Feature, Task, Command, Level, Mode string
	Files                               []string
	Timeout                             time.Duration
	Actor                               alignment.Identity
}

func subjects(task Task, files []string) ([]string, error) {
	all := slices.Clone(files)
	if task.Contract == nil {
		return nil, errors.New("task contract is incomplete")
	}
	for _, artifact := range task.Contract.Artifacts {
		all = append(all, artifact.Path)
	}
	return paths(all, true)
}
func artifacts(store *safeio.Store, task Task) error {
	if task.Contract == nil {
		return errors.New("task contract is incomplete")
	}
	for _, artifact := range task.Contract.Artifacts {
		raw, err := store.ReadFile(artifact.Path, 16*strictjson.MaxBytes)
		if err != nil || hash(raw) != artifact.SHA256 {
			return errors.New("explicit contract artifact is missing, redirected or changed; refreeze explicitly")
		}
	}
	return nil
}
func Check(ctx context.Context, root string, request CheckRequest, now time.Time) (Result, error) {
	value := result("task-check-invalid")
	if !actorValid(request.Actor) || !level(request.Level) || !mode(request.Mode) || request.Timeout <= 0 || request.Timeout > 24*time.Hour {
		return value, errors.New("task check actor, evidence declarations or timeout is invalid")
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
	if task.Contract == nil || validateContract(task.Contract) != nil {
		value.Code = "task-contract-incomplete"
		return value, nil
	}
	if request.Command != task.Contract.Command {
		value.Code = "task-command-not-frozen"
		return value, nil
	}
	if err := artifacts(store, *task); err != nil {
		return value, err
	}
	files, err := paths(request.Files, true)
	if err != nil {
		return value, err
	}
	for _, file := range files {
		if !inScope(file, task.AllowedPaths) {
			value.Code = "task-check-scope-invalid"
			return value, nil
		}
	}
	scope, err := subjects(*task, files)
	if err != nil {
		return value, err
	}
	snapshot, err := source.CaptureWorktreeContext(ctx, root, scope, scope)
	if err != nil {
		return value, err
	}
	argv, err := verification.ParseCommand(request.Command)
	if err != nil {
		return value, err
	}
	var planAtStart *observation.Plan
	if plan, e := claim.BuildVerificationPlan(ctx, root, verificationplan.Request{Scope: scope}); e == nil && slices.Contains([]string{"reuse", "targeted", "rerun"}, plan.Decision) {
		planAtStart = &observation.Plan{ID: observation.PlanID(plan), Decision: plan.Decision}
	}
	started := time.Now()
	main, err := verification.ExecuteScoped(ctx, root, request.Actor.OwnerID, argv, scope, request.Timeout, nil)
	if err != nil {
		return value, err
	}
	var opaque [16]byte
	if _, err := rand.Read(opaque[:]); err != nil {
		return value, err
	}
	run := CheckRun{ID: "frg-" + hex.EncodeToString(opaque[:]), OwnerID: request.Actor.OwnerID, Feature: f.ID, Task: task.ID, Epoch: task.Epoch, ContractSHA256: ContractDigest(*task), Command: request.Command, Files: files, Subject: snapshot, Level: request.Level, Mode: request.Mode, Main: main, Criteria: []CriterionRun{}, Status: main.Status, ExitCode: main.ExitCode, CreatedAt: now}
	if main.Status != "passed" && run.ExitCode == 0 {
		run.ExitCode = -2
	}
	for _, criterion := range task.Contract.Criteria {
		item := CriterionRun{ID: criterion.ID, Kind: criterion.Kind, Status: "unverified", Command: criterion.Command}
		if criterion.Kind == "check" {
			if criterion.Command == run.Command {
				copy := main
				item.Execution = &copy
				item.Status = main.Status
			} else if main.Status == "passed" {
				argv, err := verification.ParseCommand(criterion.Command)
				if err != nil {
					return value, err
				}
				executed, err := verification.ExecuteScoped(ctx, root, request.Actor.OwnerID, argv, scope, request.Timeout, nil)
				if err != nil {
					return value, err
				}
				item.Execution = &executed
				item.Status = executed.Status
			}
			if item.Execution != nil && item.Status != "passed" {
				run.Status = "failed"
				if run.ExitCode == 0 {
					run.ExitCode = item.Execution.ExitCode
					if run.ExitCode == 0 {
						run.ExitCode = -2
					}
				}
			}
		}
		run.Criteria = append(run.Criteria, item)
	}
	run.DurationMS = time.Since(started).Milliseconds()
	final, err := source.CaptureWorktreeContext(ctx, root, scope, scope)
	if err != nil {
		return value, err
	}
	if final.Fingerprint != snapshot.Fingerprint {
		run.Status = "failed"
		run.ExitCode = -2
	}
	if err := artifacts(store, *task); err != nil {
		return value, err
	}
	raw := marshal(run)
	if len(raw) > strictjson.MaxBytes {
		return value, errors.New("feature check receipt exceeds supported bound")
	}
	path := Directory + "/checks/" + run.ID + ".json"
	if err := store.PublishNew(path, raw); err != nil {
		return value, err
	}
	task.Run = &Reference{path, hash(raw)}
	task.VerificationCommand = run.Command
	task.Reviews = map[string]CriterionReview{}
	if task.Status == "completed" {
		task.Status = "awaiting-acceptance"
		task.Outcome = "reopened"
	}
	f.UpdatedAt = now
	release, err := beginMutation(ctx, store)
	if err != nil {
		return value, err
	}
	defer release()
	committed, err := commit(ctx, store, state, digest, updated, request.Actor, "check", request.Feature, request.Task, now)
	if err != nil {
		return publicationFailure(value, err, request.Feature, request.Task), err
	}
	value.Code = "task-check-failed"
	if run.Status == "passed" {
		value.Status = "pass"
		value.Code = "task-check-passed"
	}
	value.Revision = committed.Revision
	value.Run = &run
	value.Task = task
	value.Warnings = append(value.Warnings, project(ctx, root, store, committed)...)
	attachDeliveryObservation(ctx, store, committed, "check", request.Feature, request.Task, &run, &value, planAtStart)
	return value, nil
}

func readRun(ctx context.Context, root string, store *safeio.Store, feature Feature, task Task) (CheckRun, error) {
	var value CheckRun
	if task.Run == nil || task.Contract == nil {
		return value, errors.New("task execution or contract is missing")
	}
	raw, err := store.ReadFile(task.Run.Path, strictjson.MaxBytes)
	if err != nil || hash(raw) != task.Run.SHA256 {
		return value, errors.New("task execution receipt changed")
	}
	if err := strictjson.Decode(raw, &value); err != nil {
		return value, err
	}
	if !bytes.Equal(marshal(value), raw) || !runPattern.MatchString(value.ID) || task.Run.Path != Directory+"/checks/"+value.ID+".json" || value.Feature != feature.ID || value.Task != task.ID || value.Epoch != task.Epoch || value.ContractSHA256 != ContractDigest(task) || value.Command != task.Contract.Command || !level(value.Level) || !mode(value.Mode) || value.DurationMS < 0 || value.CreatedAt.IsZero() || value.Subject.Validate() != nil || value.Criteria == nil || len(value.Criteria) != len(task.Contract.Criteria) {
		return value, errors.New("task execution identity differs from frozen contract")
	}
	files, err := paths(value.Files, true)
	if err != nil || !slices.Equal(files, value.Files) {
		return value, errors.New("task execution file set is invalid")
	}
	scope, err := subjects(task, files)
	if err != nil || !slices.Equal(scope, value.Subject.Scope) {
		return value, errors.New("task execution omitted contract artifacts")
	}
	current, err := source.CaptureWorktreeContext(ctx, root, value.Subject.Scope, value.Subject.KnownPaths())
	if err != nil || current.Fingerprint != value.Subject.Fingerprint {
		return value, errors.New("task execution source changed")
	}
	return value, nil
}

// validateExecution consumes original native receipt/log/source facts. A
// local feature receipt and an asserted successful claim cannot turn a real
// failed process into a pass or substitute a different command's logs.
func validateExecution(ctx context.Context, root string, run CheckRun, command string, value verification.Result) error {
	argv, err := verification.ParseCommand(command)
	if err != nil {
		return err
	}
	commandSHA, err := evidence.CommandDigest(argv)
	if err != nil {
		return err
	}
	observed, err := verification.ReadObserved(ctx, root, run.OwnerID, value.ExecutionReceipt)
	if err != nil {
		return err
	}
	if observed.Body.CommandSHA256 != commandSHA || observed.Body.RunID != value.RunID || observed.Body.Status != value.Status || observed.Body.ExitCode != value.ExitCode || observed.Body.SourceFingerprint != run.Subject.Fingerprint || observed.Body.SourceAfterFingerprint != run.Subject.Fingerprint || !slices.Equal(observed.Source.Scope, run.Subject.Scope) || !bytes.Equal(marshal(observed.Body.Logs), marshal(value.Logs)) {
		return errors.New("task check differs from original observed execution")
	}
	return nil
}
func canonicalFiles(files []string) []string {
	v := slices.Clone(files)
	sort.Strings(v)
	return slices.Compact(v)
}

package feature

import (
	"context"
	"fmt"
	"strings"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type CriterionState struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}
type TaskView struct {
	Task
	CurrentStatus   string           `json:"current_status"`
	ContractCheck   Validity         `json:"contract_check"`
	Coverage        []CriterionState `json:"criterion_coverage"`
	CurrentValidity *Validity        `json:"current_validity,omitempty"`
}
type FeatureView struct {
	ID             string     `json:"id"`
	Title          string     `json:"title"`
	Package        string     `json:"package"`
	Status         string     `json:"status"`
	RecordedStatus string     `json:"recorded_status"`
	PlanApproval   string     `json:"plan_approval"`
	Tasks          []TaskView `json:"tasks"`
	Unmanaged      []string   `json:"unmanaged_projections"`
}

func coverage(ctx context.Context, root string, store *safeio.Store, f Feature, task Task) []CriterionState {
	states := []CriterionState{}
	if task.Contract == nil {
		return states
	}
	run, err := readRun(ctx, root, store, f, task)
	reportFresh := true
	if task.Report != nil {
		raw, e := store.ReadFile(task.Report.Path, strictjson.MaxBytes)
		reportFresh = e == nil && hash(raw) == task.Report.SHA256
	}
	for i, criterion := range task.Contract.Criteria {
		item := CriterionState{ID: criterion.ID, Kind: criterion.Kind, Status: "unverified", Reason: "check-not-recorded"}
		if criterion.Kind == "unbound" {
			item.Reason = "mapping-not-declared"
		} else if err == nil && len(run.Criteria) > i && run.Criteria[i].ID == criterion.ID && run.Criteria[i].Kind == criterion.Kind {
			if criterion.Kind == "review" {
				if reportFresh && validateCriterionReview(ctx, root, store, task, criterion, run) == nil {
					item.Status = "passed"
					item.Reason = "explicit-review-assertion"
				} else {
					item.Reason = "review-missing-rejected-or-stale"
				}
			} else if executed := run.Criteria[i].Execution; executed != nil && run.Criteria[i].Command == criterion.Command && validateExecution(ctx, root, run, criterion.Command, *executed) == nil {
				item.Status = executed.Status
				item.Reason = "check-executed"
			}
		}
		states = append(states, item)
	}
	return states
}
func currentFeature(ctx context.Context, root string, store *safeio.Store, f Feature) FeatureView {
	value := FeatureView{ID: f.ID, Title: f.Title, Package: f.Package, Status: f.Status, RecordedStatus: f.Status, PlanApproval: f.PlanApproval, Tasks: []TaskView{}, Unmanaged: []string{}}
	cache := map[string]Validity{}
	for _, task := range f.Tasks {
		item := TaskView{Task: task, CurrentStatus: task.Status, ContractCheck: Validity{Status: "pass", Code: "task-contract-complete", Message: "Mechanical completeness only."}, Coverage: coverage(ctx, root, store, f, task)}
		if task.Contract == nil || validateContract(task.Contract) != nil {
			item.ContractCheck = invalid("task-contract-incomplete", "Freeze a complete explicit contract.")
		}
		if task.Status == "completed" {
			valid := dependencyValidity(ctx, root, store, f, task, cache, map[string]bool{})
			if valid.Status == "pass" {
				valid, _ = validateTask(ctx, root, store, f, task, task.Claim, task.VerificationCommand, false)
			}
			cache[task.ID] = valid
			item.CurrentValidity = &valid
			if valid.Status != "pass" {
				item.CurrentStatus = "awaiting-acceptance"
				if value.Status == "completed" {
					value.Status = "awaiting-acceptance"
				}
			}
		}
		value.Tasks = append(value.Tasks, item)
	}
	names := []string{"00-plan.md", "90-acceptance.md"}
	for _, task := range f.Tasks {
		names = append(names, task.ID+"-task.md")
	}
	for _, name := range names {
		raw, err := store.ReadFile(f.Package+"/"+name, strictjson.MaxBytes)
		if err != nil {
			value.Unmanaged = append(value.Unmanaged, name)
			continue
		}
		if _, ok := ReplaceManaged(string(raw), ""); !ok {
			value.Unmanaged = append(value.Unmanaged, name)
		}
	}
	return value
}
func Status(ctx context.Context, root, id string) (Result, error) {
	value := result("feature-status-invalid")
	store, err := open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	state, _, err := readState(ctx, store)
	if err != nil {
		return value, err
	}
	f, err := selectFeature(&state, id)
	if err != nil {
		return value, err
	}
	view := currentFeature(ctx, root, store, *f)
	value.Status, value.Code, value.Revision = "pass", "feature-status", state.Revision
	value.View = &view
	return value, ctx.Err()
}
func project(ctx context.Context, root string, store *safeio.Store, state State) []string {
	warnings := []string{}
	snapshot, err := history.ReadRetainedAuthority(ctx, store)
	if err != nil {
		return []string{"state committed; projection ownership history unavailable"}
	}
	ownership, err := indexDocuments(ctx, store, snapshot)
	if err != nil {
		return []string{"state committed; projection ownership conflicts preserved"}
	}
	plans := map[string]DocumentPlan{}
	for _, plan := range state.Documents {
		plans[plan.Path] = plan
	}
	for _, f := range state.Features {
		view := currentFeature(ctx, root, store, f)
		rows := []string{"| Task | Status | Outcome | Claim |", "| --- | --- | --- | --- |"}
		criteria := []string{"| Criterion | Status | Evidence |", "| --- | --- | --- |"}
		for _, task := range view.Tasks {
			proof := task.Claim
			if proof == "" {
				proof = "-"
			}
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |", task.ID, task.CurrentStatus, task.Outcome, proof))
			for _, item := range task.Coverage {
				criteria = append(criteria, fmt.Sprintf("| %s/%s | %s | %s |", task.ID, item.ID, item.Status, item.Kind))
			}
		}
		acceptance := "Status: " + view.Status + "\n\n" + strings.Join(rows, "\n")
		if len(criteria) > 2 {
			acceptance += "\n\n" + strings.Join(criteria, "\n")
		}
		bodies := map[string]string{"90-acceptance.md": acceptance, "00-plan.md": "Plan approval: " + f.PlanApproval + "\nExecution status: " + view.Status + "\n\n" + strings.Join(rows, "\n")}
		for _, task := range view.Tasks {
			bodies[task.ID+"-task.md"] = fmt.Sprintf("Current status: %s\nRecorded status: %s\nContract: %s\nOutcome: %s", task.CurrentStatus, task.Status, task.ContractCheck.Status, task.Outcome)
		}
		for name, body := range bodies {
			path := f.Package + "/" + name
			plan, exists := plans[path]
			if !exists {
				warnings = append(warnings, "state committed; unknown projection preserved: "+path)
				continue
			}
			owned, err := ownership.owned(ctx, store, plan)
			if err != nil || !owned {
				warnings = append(warnings, "state committed; never-published authored projection preserved: "+path)
				continue
			}
			if _, err := store.RecoverFixed(ctx, path); err != nil {
				warnings = append(warnings, "state committed; pending projection conflict preserved: "+path)
				continue
			}
			raw, err := store.ReadFile(path, strictjson.MaxBytes)
			if err != nil {
				warnings = append(warnings, "state committed; projection unavailable: "+path)
				continue
			}
			updated, ok := ReplaceManaged(string(raw), body)
			if !ok {
				warnings = append(warnings, "authored projection preserved without one owned marker pair: "+path)
				continue
			}
			if updated == string(raw) {
				continue
			}
			if err := store.ReplaceIfDigest(ctx, path, hash(raw), []byte(updated), strictjson.MaxBytes); err != nil {
				warnings = append(warnings, "state committed; changed projection preserved: "+path)
			}
		}
	}
	return warnings
}

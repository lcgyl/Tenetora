// Package feature manages explicit, evidence-bound delivery contracts. Native
// records never adopt Python execution authority or approve an authored plan.
package feature

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/alignment"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/textpolicy"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
	"github.com/lcgyl/tenetora/internal/verification"
)

const Format = "tenetora-go-feature-delivery-v2"
const Directory = stateformat.Directory + "/features"
const Path = Directory + "/state.json"
const lockPath = Directory + "/.features.lock"
const eventKind = "feature-state-candidate-v1"
const maxFeatures = 64
const maxTasks = 256

var slugPattern = lazypattern.New(`^[a-z0-9][a-z0-9._-]{1,63}$`)
var taskPattern = lazypattern.New(`^T[0-9]{2,4}$`)
var digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)
var runPattern = lazypattern.New(`^frg-[0-9a-f]{32}$`)
var claimPattern = lazypattern.New(`^gclaim-[0-9a-f]{32}$`)

type State struct {
	Root      string             `json:"project_sha256"`
	Revision  uint64             `json:"revision"`
	Actor     alignment.Identity `json:"identity"`
	UpdatedAt time.Time          `json:"updated_at"`
	Features  []Feature          `json:"features"`
	Documents []DocumentPlan     `json:"document_plans"`
}
type Feature struct {
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Package      string    `json:"package"`
	Status       string    `json:"status"`
	PlanApproval string    `json:"plan_approval"`
	Tasks        []Task    `json:"tasks"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
type Task struct {
	ID                  string                     `json:"id"`
	Title               string                     `json:"title"`
	Scope               string                     `json:"scope"`
	DependsOn           []string                   `json:"depends_on"`
	EvidenceLevel       string                     `json:"evidence_level"`
	EvidenceMode        string                     `json:"evidence_mode"`
	AllowedPaths        []string                   `json:"allowed_paths"`
	BaseHead            string                     `json:"base_head"`
	Status              string                     `json:"status"`
	Outcome             string                     `json:"outcome"`
	Contract            *Contract                  `json:"contract"`
	Epoch               uint64                     `json:"contract_epoch"`
	ResetSequence       uint64                     `json:"reset_sequence"`
	Run                 *Reference                 `json:"run"`
	Report              *ImplementationReport      `json:"report"`
	Claim               string                     `json:"claim_proof"`
	VerificationCommand string                     `json:"verification_command"`
	DurationMS          int64                      `json:"duration_ms"`
	Reviews             map[string]CriterionReview `json:"criterion_reviews"`
}
type Artifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Criterion struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	Required    bool   `json:"required"`
	Command     string `json:"command"`
}
type Contract struct {
	Deliverable string      `json:"deliverable"`
	Acceptance  []string    `json:"acceptance"`
	Command     string      `json:"verification_command"`
	Timebox     string      `json:"timebox"`
	Rationale   string      `json:"rationale"`
	Artifacts   []Artifact  `json:"artifacts"`
	Criteria    []Criterion `json:"criteria"`
}
type Reference struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type ImplementationReport struct {
	Reference
	Files []string `json:"files"`
	Level string   `json:"evidence_level"`
	Mode  string   `json:"evidence_mode"`
}
type CriterionReview struct {
	Report                     Reference `json:"report"`
	Outcome                    string    `json:"outcome"`
	ReviewerKind               string    `json:"reviewer_kind"`
	ContractSHA256             string    `json:"contract_sha256"`
	Run                        Reference `json:"run"`
	ImplementationReportSHA256 string    `json:"implementation_report_sha256"`
	Assurance                  string    `json:"assurance"`
}
type CheckRun struct {
	ID             string                 `json:"run_id"`
	OwnerID        string                 `json:"owner_id"`
	Feature        string                 `json:"feature"`
	Task           string                 `json:"task"`
	Epoch          uint64                 `json:"contract_epoch"`
	ContractSHA256 string                 `json:"contract_sha256"`
	Command        string                 `json:"verification_command"`
	Files          []string               `json:"files"`
	Subject        source.ContentSnapshot `json:"subject"`
	Level          string                 `json:"evidence_level"`
	Mode           string                 `json:"evidence_mode"`
	Main           verification.Result    `json:"main"`
	Criteria       []CriterionRun         `json:"criteria"`
	Status         string                 `json:"status"`
	ExitCode       int                    `json:"exit_code"`
	DurationMS     int64                  `json:"duration_ms"`
	CreatedAt      time.Time              `json:"created_at"`
}
type CriterionRun struct {
	ID        string               `json:"id"`
	Kind      string               `json:"kind"`
	Status    string               `json:"status"`
	Command   string               `json:"command"`
	Execution *verification.Result `json:"execution"`
}
type Result struct {
	Format                string               `json:"format"`
	Status                string               `json:"status"`
	Code                  string               `json:"code"`
	Revision              uint64               `json:"revision"`
	Feature               *Feature             `json:"feature,omitempty"`
	Task                  *Task                `json:"task,omitempty"`
	Run                   *CheckRun            `json:"run,omitempty"`
	View                  *FeatureView         `json:"view,omitempty"`
	Prompt                string               `json:"prompt,omitempty"`
	Diagnostics           []Diagnostic         `json:"diagnostics,omitempty"`
	Warnings              []string             `json:"warnings"`
	AuthorizationEligible bool                 `json:"authorization_eligible"`
	Activity              *observation.Outcome `json:"activity,omitempty"`
}

func result(code string) Result {
	return Result{Format: Format, Status: "fail", Code: code, Warnings: []string{}}
}
func hash(raw []byte) string                     { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func marshal(value any) []byte                   { raw, _ := json.Marshal(value); return raw }
func oneOf(value string, choices ...string) bool { return slices.Contains(choices, value) }
func level(value string) bool                    { return oneOf(value, "L1", "L2", "L3", "L4") }
func mode(value string) bool                     { return oneOf(value, "static", "mock", "real", "mixed") }
func text(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && textpolicy.Content(value, limit) == nil
}
func paths(values []string, nonempty bool) ([]string, error) {
	if nonempty && len(values) == 0 {
		return nil, errors.New("at least one project-relative file is required")
	}
	for _, value := range values {
		if value == "." || !source.CanonicalGitPath(strings.ReplaceAll(value, "\\", "/")) {
			return nil, errors.New("feature paths must name project-relative source files")
		}
	}
	return source.NormalizeContentScope(values)
}
func inScope(path string, scope []string) bool {
	if len(scope) == 0 {
		return true
	}
	for _, parent := range scope {
		if path == parent || strings.HasPrefix(path, parent+"/") {
			return true
		}
	}
	return false
}
func ContractDigest(task Task) string {
	return hash(marshal(struct {
		Title, Scope               string
		Dependencies, AllowedPaths []string
		Level, Mode                string
		Contract                   *Contract
	}{task.Title, task.Scope, task.DependsOn, task.AllowedPaths, task.EvidenceLevel, task.EvidenceMode, task.Contract}))
}
func AggregateStatus(tasks []Task) string {
	all := len(tasks) > 0
	awaiting := false
	for _, task := range tasks {
		if task.Status == "blocked" {
			return "blocked"
		}
		all = all && task.Status == "completed"
		awaiting = awaiting || task.Status == "completed" || task.Status == "awaiting-acceptance"
	}
	if all {
		return "completed"
	}
	if awaiting {
		return "awaiting-acceptance"
	}
	return "planned"
}
func FreezeCriteria(acceptance []string, command string, checks, reviews []string) ([]Criterion, error) {
	if len(acceptance) == 0 || len(acceptance) > 128 || !text(command, verification.MaxCommandTextBytes) {
		return nil, errors.New("criteria need bounded acceptance and main command")
	}
	values := make([]Criterion, len(acceptance))
	known := map[string]int{}
	for i, description := range acceptance {
		if !text(description, 8192) {
			return nil, errors.New("acceptance criterion is invalid")
		}
		id := fmt.Sprintf("A%02d", i+1)
		known[id] = i
		values[i] = Criterion{ID: id, Description: description, Kind: "unbound", Required: true}
	}
	assigned := map[string]bool{}
	for _, kind := range []string{"check", "review"} {
		mappings := checks
		if kind == "review" {
			mappings = reviews
		}
		for _, mapping := range mappings {
			id, specific, has := strings.Cut(mapping, "=")
			i, ok := known[id]
			if !ok || assigned[id] || kind == "review" && has {
				return nil, errors.New("criterion mapping is unknown, duplicate or invalid")
			}
			assigned[id] = true
			values[i].Kind = kind
			if kind == "check" {
				selected := command
				if has {
					selected = specific
				}
				if !text(selected, verification.MaxCommandTextBytes) {
					return nil, errors.New("criterion command is invalid")
				}
				values[i].Command = selected
			}
		}
	}
	if len(values) == 1 && len(assigned) == 0 {
		values[0].Kind = "check"
		values[0].Command = command
	}
	return values, nil
}
func validateContract(value *Contract) error {
	if value == nil {
		return nil
	}
	if !text(value.Deliverable, 16384) || !text(value.Command, verification.MaxCommandTextBytes) || !text(value.Timebox, 2048) || !text(value.Rationale, 16384) || value.Artifacts == nil || value.Criteria == nil || value.Acceptance == nil || len(value.Acceptance) == 0 || len(value.Acceptance) > 128 || len(value.Criteria) != len(value.Acceptance) || len(value.Artifacts) > 128 {
		return errors.New("feature contract is incomplete")
	}
	if argv, err := verification.ParseCommand(value.Command); err != nil || len(argv) == 0 {
		return errors.New("feature main command cannot be tokenized")
	}
	seen := map[string]bool{}
	for _, artifact := range value.Artifacts {
		if _, err := paths([]string{artifact.Path}, true); err != nil || !digestPattern.MatchString(artifact.SHA256) || seen[artifact.Path] {
			return errors.New("feature artifact reference is invalid")
		}
		seen[artifact.Path] = true
	}
	for i, item := range value.Criteria {
		if item.ID != fmt.Sprintf("A%02d", i+1) || item.Description != value.Acceptance[i] || !text(item.Description, 8192) || !item.Required || !oneOf(item.Kind, "check", "review", "unbound") || item.Kind != "check" && item.Command != "" {
			return errors.New("feature criterion differs from acceptance")
		}
		if item.Kind == "check" {
			argv, err := verification.ParseCommand(item.Command)
			if !text(item.Command, verification.MaxCommandTextBytes) || err != nil || len(argv) == 0 {
				return errors.New("feature criterion command is invalid")
			}
		}
	}
	return nil
}
func validateState(value State, root string) error {
	if value.Root != root || value.Revision > 1_000_000 || value.Features == nil || value.Documents == nil || len(value.Features) > maxFeatures {
		return errors.New("feature state root or bounds are invalid")
	}
	features := map[string]bool{}
	for _, feature := range value.Features {
		if !slugPattern.MatchString(feature.ID) || features[feature.ID] || feature.Package != "docs/features/"+feature.ID || !text(feature.Title, 2048) || feature.Tasks == nil || len(feature.Tasks) == 0 || len(feature.Tasks) > maxTasks || !text(feature.PlanApproval, 2048) || feature.CreatedAt.IsZero() || feature.UpdatedAt.Before(feature.CreatedAt) || feature.UpdatedAt.After(value.UpdatedAt) || feature.Status != AggregateStatus(feature.Tasks) {
			return errors.New("feature identity, package or status is invalid")
		}
		features[feature.ID] = true
		tasks := map[string]Task{}
		for _, task := range feature.Tasks {
			normal, err := source.NormalizeContentScope(task.AllowedPaths)
			if !taskPattern.MatchString(task.ID) || tasks[task.ID].ID != "" || !text(task.Title, 2048) || !oneOf(task.Scope, "backend", "frontend", "cross") || !level(task.EvidenceLevel) || !mode(task.EvidenceMode) || task.DependsOn == nil || task.AllowedPaths == nil || err != nil || !slices.Equal(normal, task.AllowedPaths) || !oneOf(task.Status, "planned", "awaiting-acceptance", "completed", "blocked") || !oneOf(task.Outcome, "unlabeled", "accepted", "reopened", "rejected", "unknown") || task.Epoch > 1_000_000 || task.Reviews == nil || len(task.Reviews) > 128 || task.DurationMS < 0 {
				return errors.New("feature task shape is invalid")
			}
			if err := validateContract(task.Contract); err != nil {
				return err
			}
			if task.Run != nil && (!strings.HasPrefix(task.Run.Path, Directory+"/checks/") || !digestPattern.MatchString(task.Run.SHA256)) {
				return errors.New("feature execution reference is invalid")
			}
			if task.Report != nil {
				normal, err := paths(task.Report.Files, true)
				if _, e := paths([]string{task.Report.Path}, true); e != nil || err != nil || !slices.Equal(normal, task.Report.Files) || !digestPattern.MatchString(task.Report.SHA256) || task.Report.Level != "" && !level(task.Report.Level) || task.Report.Mode != "" && !mode(task.Report.Mode) {
					return errors.New("feature report reference is invalid")
				}
			}
			if task.Claim != "" && !claimPattern.MatchString(task.Claim) {
				return errors.New("feature claim reference is invalid")
			}
			seen := map[string]bool{}
			for _, id := range task.DependsOn {
				if !taskPattern.MatchString(id) || seen[id] || id == task.ID {
					return errors.New("feature dependency is invalid")
				}
				seen[id] = true
			}
			tasks[task.ID] = task
		}
		if err := validateDependencies(tasks); err != nil {
			return err
		}
	}
	return validateDocuments(value)
}

func validateDependencies(tasks map[string]Task) error {
	heights, visiting := map[string]int{}, map[string]bool{}
	var visit func(string) (int, error)
	visit = func(id string) (int, error) {
		if visiting[id] {
			return 0, errors.New("feature dependency cycle")
		}
		if height := heights[id]; height != 0 {
			return height, nil
		}
		task, ok := tasks[id]
		if !ok {
			return 0, errors.New("feature dependency is missing")
		}
		visiting[id] = true
		height := 1
		for _, dependency := range task.DependsOn {
			child, err := visit(dependency)
			if err != nil {
				return 0, err
			}
			if child+1 > height {
				height = child + 1
			}
			if height > 128 {
				return 0, errors.New("feature dependency depth limit")
			}
		}
		delete(visiting, id)
		heights[id] = height
		return height, nil
	}
	for id := range tasks {
		if _, err := visit(id); err != nil {
			return err
		}
	}
	return nil
}

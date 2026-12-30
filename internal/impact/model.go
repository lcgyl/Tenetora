// Package impact records bounded declared preflight work over actual Git and
// affected content. A matched impact record is advice, never test observation
// or permission to commit, publish, deploy or replace project rules.
package impact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const Format = "tenetora-go-change-impact-v2"
const Directory = stateformat.Directory + "/impact"
const Path = Directory + "/current.json"
const lockPath = Directory + "/.impact.lock"
const eventKind = "change-impact-candidate-v1"

var idPattern = lazypattern.New(`^gimpact-[0-9a-f]{32}$`)
var digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)
var headPattern = lazypattern.New(`^(?:[0-9a-f]{40}|[0-9a-f]{64}|unavailable)$`)
var kinds = []string{"constructor", "public-api", "interface", "schema", "cli", "hook", "manifest", "runtime", "cross-module", "rename", "behavior", "other"}

type Record struct {
	Root                string              `json:"project_sha256"`
	Revision            uint64              `json:"revision"`
	ID                  string              `json:"preflight_id"`
	Lifecycle           string              `json:"lifecycle_status"`
	Kind                string              `json:"kind"`
	Summary             string              `json:"summary"`
	Tools               []string            `json:"impact_tools"`
	Symbols             []string            `json:"symbols"`
	Scopes              []string            `json:"scopes"`
	Affected            []string            `json:"affected_files"`
	ReferenceCount      int                 `json:"reference_count"`
	BaselineCommand     string              `json:"baseline_command"`
	BaselineStatus      string              `json:"baseline_status"`
	BaselineReason      string              `json:"baseline_reason"`
	BaselineDirty       []string            `json:"baseline_dirty_paths"`
	Observed            []string            `json:"observed_paths"`
	Repo                string              `json:"repo"`
	Target              string              `json:"target_sha256"`
	Head                string              `json:"base_head"`
	StartedAt           time.Time           `json:"started_at"`
	UpdatedAt           time.Time           `json:"updated_at"`
	RescanCommand       string              `json:"rescan_command"`
	RescanStatus        string              `json:"rescan_status"`
	VerificationCommand string              `json:"verification_command"`
	VerificationStatus  string              `json:"verification_status"`
	FirstPass           bool                `json:"first_verification_pass"`
	Snapshot            *source.ImpactScope `json:"affected_scope_snapshot"`
	CancelReason        string              `json:"cancel_reason"`
}
type StartRequest struct {
	GitPath, Kind, Summary                          string
	Tools, Symbols, Scopes, Affected                []string
	ReferenceCount                                  int
	BaselineCommand, BaselineStatus, BaselineReason string
	Replace                                         bool
	ExpectedID                                      string
}
type CompleteRequest struct{ GitPath, RescanCommand, RescanStatus, VerificationCommand, VerificationStatus string }
type Result struct {
	Format                string                       `json:"format"`
	Version               int                          `json:"version"`
	Status                string                       `json:"status"`
	Lifecycle             string                       `json:"lifecycle_status"`
	Revision              uint64                       `json:"revision"`
	Record                *Record                      `json:"record,omitempty"`
	Code                  string                       `json:"code,omitempty"`
	Message               string                       `json:"message,omitempty"`
	HeadTransition        *source.ImpactHeadTransition `json:"head_transition,omitempty"`
	AuthorizationEligible bool                         `json:"authorization_eligible"`
	Assurance             string                       `json:"assurance"`
}

func result() Result {
	return Result{Format: Format, Version: 1, Status: "pass", Lifecycle: "idle", Assurance: "declared-analysis-and-check-status; actual-Git-content-binding; no-operation-authority"}
}
func output(record Record) Result {
	value := result()
	if record.Revision != 0 {
		value.Lifecycle, value.Revision = record.Lifecycle, record.Revision
		value.Record = &record
	}
	return value
}
func fail(code, message, lifecycle string) Result {
	value := result()
	value.Status, value.Code, value.Message, value.Lifecycle = "error", code, message, lifecycle
	return value
}
func hash(raw []byte) string   { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func marshal(value any) []byte { raw, _ := json.Marshal(value); return raw }
func cleanText(raw string, required bool) (string, error) {
	if textpolicy.Content(raw, 4000) != nil || utf8.RuneCountInString(raw) > 1000 {
		return "", errors.New("impact metadata is invalid, oversized or contains a credential")
	}
	value := strings.TrimFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f })
	if required && value == "" {
		return "", errors.New("required impact metadata is empty")
	}
	return inputguard.RedactData(value), nil
}
func cleanList(values []string) ([]string, error) {
	result := []string{}
	if len(values) > 200 {
		return nil, errors.New("impact metadata list exceeds limit")
	}
	for _, value := range values {
		clean, err := cleanText(value, true)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(result, clean) {
			result = append(result, clean)
		}
	}
	return result, nil
}
func paths(values []string, max int) ([]string, error) {
	if len(values) > max {
		return nil, errors.New("impact path list exceeds limit")
	}
	result := []string{}
	for _, raw := range values {
		value := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
		if value == "" || strings.HasPrefix(value, "/") || strings.HasPrefix(value, "~/") {
			return nil, errors.New("impact paths must be project-relative")
		}
		parts := []string{}
		for _, part := range strings.Split(value, "/") {
			if part != "" && part != "." {
				parts = append(parts, part)
			}
		}
		value = strings.Join(parts, "/")
		if !source.CanonicalGitPath(value) || value == stateformat.Directory || strings.HasPrefix(strings.ToLower(value), strings.ToLower(stateformat.Directory)+"/") {
			return nil, errors.New("impact path is invalid or private runtime state")
		}
		result = append(result, value)
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}
func validate(value Record, root string) error {
	if value.Root != root || value.Revision == 0 || value.Revision > 1_000_000 || !idPattern.MatchString(value.ID) || !slices.Contains([]string{"active", "completed", "failed", "cancelled"}, value.Lifecycle) || !slices.Contains(kinds, value.Kind) || value.ReferenceCount < 0 || value.ReferenceCount > 1_000_000 || !digestPattern.MatchString(value.Target) || value.Repo == "" || !headPattern.MatchString(value.Head) || value.StartedAt.IsZero() || value.UpdatedAt.Before(value.StartedAt) {
		return errors.New("impact record identity, lifecycle or repository is invalid")
	}
	for _, list := range [][]string{value.Tools, value.Symbols, value.Scopes} {
		if list == nil {
			return errors.New("impact lists cannot be null")
		}
		clean, err := cleanList(list)
		if err != nil || !slices.Equal(clean, list) {
			return errors.New("impact text list is invalid")
		}
	}
	if len(value.Tools) == 0 || len(value.Symbols)+len(value.Scopes)+len(value.Affected) == 0 {
		return errors.New("impact analysis inventory is incomplete")
	}
	for _, field := range []string{value.Summary, value.BaselineCommand, value.BaselineReason, value.RescanCommand, value.VerificationCommand, value.CancelReason} {
		if _, err := cleanText(field, false); err != nil {
			return err
		}
	}
	if value.Summary == "" || !slices.Contains([]string{"passed", "failed", "skipped"}, value.BaselineStatus) || value.BaselineStatus == "skipped" && value.BaselineReason == "" || value.BaselineStatus != "skipped" && value.BaselineCommand == "" {
		return errors.New("impact baseline is incomplete")
	}
	for _, item := range []struct {
		values []string
		max    int
	}{{value.Affected, 200}, {value.Observed, 200}, {value.BaselineDirty, 10000}} {
		if item.values == nil {
			return errors.New("impact paths cannot be null")
		}
		clean, err := paths(item.values, item.max)
		if err != nil || !slices.Equal(clean, item.values) {
			return errors.New("impact paths are not canonical and sorted")
		}
	}
	if value.Lifecycle == "completed" {
		if value.RescanCommand == "" || value.VerificationCommand == "" || value.RescanStatus != "passed" || value.VerificationStatus != "passed" || !value.FirstPass || value.Snapshot == nil || value.Snapshot.Validate() != nil || value.Snapshot.ProjectSHA256 != value.Target || !slices.Equal(value.Snapshot.Paths, value.Affected) {
			return errors.New("completed impact evidence is incomplete")
		}
	} else if value.FirstPass || value.Snapshot != nil {
		return errors.New("unfinished impact cannot carry completed evidence")
	}
	if value.Lifecycle == "cancelled" && value.CancelReason == "" {
		return errors.New("cancelled impact requires reason")
	}
	return nil
}

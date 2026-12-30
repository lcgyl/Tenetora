// Package readiness composes read-only local release checks. It neither
// executes policy commands nor infers the current state of remote services.
package readiness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/currentstate"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

const Format = "tenetora-go-release-readiness-v1"

type Request struct {
	Root, ReleaseRecord      string
	RequireIndependentReview bool
	Actor                    control.Identity
}
type Check struct {
	Name       string                         `json:"name"`
	Status     string                         `json:"status"`
	Code       string                         `json:"code,omitempty"`
	Message    string                         `json:"message"`
	Version    string                         `json:"version,omitempty"`
	Decision   string                         `json:"decision,omitempty"`
	Reuse      *verificationplan.ReuseSummary `json:"claim_reuse,omitempty"`
	Mismatches []string                       `json:"mismatches,omitempty"`
	Review     *control.GitReview             `json:"review,omitempty"`
	Debt       *control.DebtInspection        `json:"debt,omitempty"`
	Required   bool                           `json:"required,omitempty"`
	Evidence   string                         `json:"evidence,omitempty"`
}
type Report struct {
	Format                string  `json:"format"`
	Version               int     `json:"version"`
	Status                string  `json:"status"`
	Scope                 string  `json:"scope"`
	Checks                []Check `json:"checks"`
	ReleaseActions        string  `json:"release_actions"`
	AuthorizationEligible bool    `json:"authorization_eligible"`
}

func sum(raw []byte) string { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }

// inputs retains exact bytes/absence for a final read fence. Public output
// never contains metadata bodies, command arguments, logs or local roots.
type inputs struct {
	store  *safeio.Store
	hashes map[string]string
}

func (v *inputs) read(path string) ([]byte, error) {
	raw, err := v.store.ReadFile(path, strictjson.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		v.hashes[path] = "missing"
		return nil, err
	}
	if err == nil {
		v.hashes[path] = sum(raw)
	}
	return raw, err
}
func (v *inputs) unchanged() bool {
	for path, expected := range v.hashes {
		raw, err := v.store.ReadFile(path, strictjson.MaxBytes)
		if expected == "missing" {
			if !errors.Is(err, fs.ErrNotExist) {
				return false
			}
			continue
		}
		if err != nil || sum(raw) != expected {
			return false
		}
	}
	return true
}
func failed(name, code, message string) Check {
	return Check{Name: name, Status: "fail", Code: code, Message: message}
}
func metadata(in *inputs) []Check {
	versionCheck := Check{Name: "version-consistency", Status: "pass", Message: "Version-bearing manifests agree.", Mismatches: []string{}}
	changelog := Check{Name: "changelog", Status: "not-applicable", Message: "No version source and changelog pair is present."}
	raw, err := in.read("skills/tenetora/VERSION")
	if errors.Is(err, fs.ErrNotExist) {
		versionCheck.Status = "not-applicable"
		versionCheck.Message = "No Tenetora release version source is present."
		return []Check{versionCheck, changelog}
	}
	if err != nil || len(raw) > 256 || !utf8.Valid(raw) || strings.TrimSpace(string(raw)) == "" {
		return []Check{failed("version-consistency", "version-invalid", "Release version source is unsafe or invalid."), failed("changelog", "version-invalid", "Release version source is unavailable.")}
	}
	version := strings.TrimSpace(string(raw))
	versionCheck.Version = version
	changelog.Version = version
	for _, path := range []string{".claude-plugin/plugin.json", ".codex-plugin/plugin.json", ".zcode-plugin/plugin.json", "tenetora.plugin.json"} {
		raw, err := in.read(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var object map[string]json.RawMessage
		var actual string
		if err != nil || strictjson.Decode(raw, &object) != nil || object == nil || json.Unmarshal(object["version"], &actual) != nil || actual != version {
			versionCheck.Mismatches = append(versionCheck.Mismatches, path)
		}
	}
	if len(versionCheck.Mismatches) > 0 {
		versionCheck.Status = "fail"
		versionCheck.Message = "Version-bearing manifests disagree or cannot be read safely."
	}
	raw, err = in.read("CHANGELOG.md")
	if !errors.Is(err, fs.ErrNotExist) {
		changelog.Status = "fail"
		changelog.Message = "Current version is missing from CHANGELOG.md or it is unsafe."
		if err == nil && regexp.MustCompile(`(?m)^##\s+`+regexp.QuoteMeta(version)+`(?:\s|$)`).Match(raw) {
			changelog.Status = "pass"
			changelog.Message = "Current version has a changelog section."
		}
	}
	return []Check{versionCheck, changelog}
}
func summarize(report *Report) {
	report.Status = "ready"
	for _, check := range report.Checks {
		if check.Status == "warn" && report.Status == "ready" {
			report.Status = "ready-with-warnings"
		}
		if check.Status == "fail" {
			report.Status = "blocked"
		}
	}
}

func Build(ctx context.Context, request Request, now time.Time) (Report, error) {
	return buildWithCheckpoint(ctx, request, now, nil)
}

func buildWithCheckpoint(ctx context.Context, request Request, now time.Time, checkpoint func() error) (Report, error) {
	report := Report{Format: Format, Version: 1, Scope: "local-only", Checks: []Check{}, ReleaseActions: "none; this command is read-only"}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	root, err := filepath.Abs(request.Root)
	if err != nil {
		return report, err
	}
	request.Root = root
	store, err := safeio.Open(request.Root)
	if err != nil {
		return report, err
	}
	defer store.Close()
	in := &inputs{store: store, hashes: map[string]string{}}
	subject, err := source.CaptureReadinessSubject(ctx, request.Root)
	if err != nil {
		return report, err
	}
	worktree := Check{Name: "worktree", Status: "pass", Message: "Worktree is clean."}
	if !subject.Clean {
		worktree.Status = "fail"
		worktree.Message = "Worktree has uncommitted changes."
	}
	report.Checks = append(report.Checks, worktree)
	plan, planErr := claim.BuildVerificationPlan(ctx, request.Root, verificationplan.Request{})
	verification := failed("verification", "verification-not-reusable", "Current source has no reusable covering verification claim.")
	if planErr == nil {
		verification.Decision = plan.Decision
		verification.Reuse = &plan.Reuse
		if plan.Decision == "reuse" && plan.Reuse.Eligible {
			verification.Status = "pass"
			verification.Code = "verification-reusable"
			verification.Message = "Current source has reusable verification evidence."
		}
	}
	report.Checks = append(report.Checks, verification)
	report.Checks = append(report.Checks, metadata(in)...)
	current, currentErr := history.Read(ctx, store)
	_, _ = in.read(currentstate.Path)
	stateView, stateCheck := currentstate.Observe(ctx, store, request.Actor, now)
	state := Check{Name: "current-state", Status: "fail", Code: stateCheck.Code, Message: stateCheck.Message}
	if currentErr != nil {
		state = failed("current-state", "current-state-invalid", "Go retained history or derived view is invalid; explicitly inspect or rebuild it.")
	} else {
		switch stateCheck.Status {
		case "pass":
			state.Status = "pass"
		case "missing":
			state.Status = "warn"
		}
	}
	report.Checks = append(report.Checks, state)
	debt, debtErr := control.InspectReviewDebt(ctx, request.Root)
	debtCheck := Check{Name: "review-debt", Status: "pass", Message: "No open unavailable independent review is recorded.", Debt: &debt}
	if debtErr != nil {
		debtCheck = failed("review-debt", "review-trail-invalid", "Review evidence cannot be read consistently.")
	} else if debt.Unavailable > 0 {
		debtCheck.Status = "fail"
		debtCheck.Message = "Unavailable independent review obligations remain."
	}
	report.Checks = append(report.Checks, debtCheck)
	review, reviewErr := control.CheckGitReview(ctx, request.Root, subject.Guard)
	accepted := reviewErr == nil && (review.Code == "independent-review-passed" || review.Code == "independent-review-passed-soft-boundary")
	reviewCheck := Check{Name: "independent-review", Status: "warn", Code: review.Code, Message: "Current HEAD has no qualifying full independent review.", Review: &review, Required: request.RequireIndependentReview}
	if accepted {
		reviewCheck.Status = review.Status
		reviewCheck.Message = "Current HEAD has a qualifying semantic review result; declared isolation assurance is retained."
	} else if request.RequireIndependentReview {
		reviewCheck.Status = "fail"
	}
	if reviewErr != nil {
		reviewCheck.Code = "independent-review-invalid"
	}
	report.Checks = append(report.Checks, reviewCheck)
	var records []recordEvidence
	if request.ReleaseRecord == "" {
		for _, name := range recordNames {
			report.Checks = append(report.Checks, Check{Name: name, Status: "unverified", Message: "Supply a source-bound release preflight record; local checks do not prove remote publication readiness."})
		}
	} else {
		report.Scope = "release-preflight"
		checks, values := releaseChecks(ctx, request, subject.Head, now, in)
		report.Checks = append(report.Checks, checks...)
		records = values
	}
	// Re-read production consumers after slower record/claim checks, then the
	// actual Git/content subject and metadata. A mixed observation is blocked.
	if checkpoint != nil {
		if err := checkpoint(); err != nil {
			return report, err
		}
	}
	consistent := in.unchanged()
	if planErr == nil {
		final, e := claim.BuildVerificationPlan(ctx, request.Root, verificationplan.Request{})
		consistent = consistent && e == nil && reflect.DeepEqual(final, plan)
	}
	if debtErr == nil {
		final, e := control.InspectReviewDebt(ctx, request.Root)
		consistent = consistent && e == nil && reflect.DeepEqual(final, debt)
	}
	if currentErr == nil {
		final, e := history.Read(ctx, store)
		consistent = consistent && e == nil && reflect.DeepEqual(final, current)
	}
	finalStateView, finalStateCheck := currentstate.Observe(ctx, store, request.Actor, now)
	consistent = consistent && reflect.DeepEqual(finalStateView, stateView) && reflect.DeepEqual(finalStateCheck, stateCheck)
	if reviewErr == nil {
		final, e := control.CheckGitReview(ctx, request.Root, subject.Guard)
		consistent = consistent && e == nil && reflect.DeepEqual(final, review)
	}
	for _, record := range records {
		fresh, e := claim.ReadRepositoryEvidence(ctx, request.Root, record.ID, record.Command, true)
		consistent = consistent && e == nil && fresh.EvidenceSHA256 == record.Evidence.EvidenceSHA256 && fresh.Fence == record.Evidence.Fence
	}
	final, err := source.CaptureReadinessSubject(ctx, request.Root)
	if err != nil {
		return report, err
	}
	consistent = consistent && final.Head == subject.Head && final.Clean == subject.Clean && final.Guard.Review.Fingerprint == subject.Guard.Review.Fingerprint && final.Content.Fingerprint == subject.Content.Fingerprint && in.unchanged()
	if !consistent {
		report.Checks = append(report.Checks, failed("input-consistency", "readiness-input-changed", "Source, state or release evidence changed during readiness inspection; rerun the read-only check."))
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	summarize(&report)
	return report, nil
}

// relativeRecord allows an explicitly selected absolute file only within the
// project. Safeio rejects links/reparse points in all descendant components.
func relativeRecord(root, path string) (string, error) {
	if filepath.IsAbs(path) {
		var err error
		path, err = filepath.Rel(root, path)
		if err != nil {
			return "", err
		}
	}
	path = filepath.ToSlash(path)
	if path == "" || path == "." || strings.Contains(path, "\\") || strings.Contains(path, ":") || strings.HasPrefix(path, "/") {
		return "", errors.New("release evidence must be project-relative")
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return "", errors.New("release evidence path is unsafe")
		}
	}
	return path, nil
}

// CombinedLogSHA binds the imported preflight log to the immutable observed
// stdout followed by stderr, matching the retained producer's join order.
func combinedLog(in *inputs, e claim.RepositoryEvidence) (string, error) {
	left, err := in.read(e.ExecutionLogs.Stdout.Path)
	if err != nil {
		return "", err
	}
	right, err := in.read(e.ExecutionLogs.Stderr.Path)
	if err != nil {
		return "", err
	}
	if sum(left) != e.ExecutionLogs.Stdout.SHA256 || sum(right) != e.ExecutionLogs.Stderr.SHA256 {
		return "", errors.New("observed execution log changed")
	}
	return sum(bytes.Join([][]byte{left, right}, nil)), nil
}

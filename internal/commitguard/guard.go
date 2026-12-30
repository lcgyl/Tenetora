// Package commitguard composes native Git safety and verification checks. It
// inspects candidates; it never stages, commits, pushes, or grants permission.
package commitguard

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/guardrails"
	changeimpact "github.com/lcgyl/tenetora/internal/impact"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/repositoryunits"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

type Options struct {
	Operation, GitPath     string
	Message                *string
	RequireMessage, Strict bool
	GitIndex               *source.GuardIndexSelection
}
type Check struct {
	Name         string   `json:"name"`
	Status       string   `json:"status"`
	Code         string   `json:"code"`
	Paths        []string `json:"paths,omitempty"`
	Failures     []string `json:"failures,omitempty"`
	AddedPaths   []string `json:"added_paths,omitempty"`
	RemovedPaths []string `json:"removed_paths,omitempty"`
	Attribution  string   `json:"attribution,omitempty"`
}
type Result struct {
	Format                string   `json:"format"`
	Action                string   `json:"action"`
	Operation             string   `json:"operation"`
	Status                string   `json:"status"`
	Checks                []Check  `json:"checks"`
	Subject               string   `json:"subject_fingerprint,omitempty"`
	ClaimProofs           []string `json:"claim_proofs"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
	Limitations           []string `json:"limitations"`
	observation           *observationCandidate
	activityPlan          *observation.Plan
	Activity              *observation.Outcome `json:"activity,omitempty"`
	gitIndex              *source.GuardIndexSelection
}

func publicPaths(paths []string) []string {
	result := []string{}
	for _, path := range paths {
		result = append(result, inputguard.RedactOutput(path))
	}
	return result
}

func Run(ctx context.Context, root string, options Options) (Result, error) {
	return runWithCheckpoint(ctx, root, options, nil)
}

func runWithCheckpoint(ctx context.Context, root string, options Options, beforeFinalGit func() error) (Result, error) {
	return runWithHooks(ctx, root, options, beforeFinalGit, nil)
}
func runWithHooks(ctx context.Context, root string, options Options, beforeFinalGit, afterSlowChecks func() error) (Result, error) {
	value := Result{Format: "tenetora-go-commit-guard-v1", Action: "commit", Operation: options.Operation, Status: "pass", Checks: []Check{}, ClaimProofs: []string{}, Limitations: []string{"guard-check-does-not-authorize-git-operations", "child-aggregate-and-crossimpact-are-independent-queries"}}
	if options.Operation == "" {
		options.Operation = "commit"
		value.Operation = "commit"
	}
	if options.Operation != "commit" && options.Operation != "push" {
		return value, errors.New("invalid Git guard operation")
	}
	if options.GitIndex != nil {
		if options.Operation != "commit" {
			value.Status = "fail"
			return value, errors.New("explicit Git index selection only supports commit")
		}
		var err error
		ctx, err = source.WithGuardIndex(ctx, options.GitIndex)
		if err != nil {
			value.Status = "fail"
			return value, err
		}
		value.gitIndex = options.GitIndex
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	add := func(name, status, code string, paths []string) {
		value.Checks = append(value.Checks, Check{Name: name, Status: status, Code: code, Paths: publicPaths(paths)})
		if status == "fail" {
			value.Status = "fail"
		}
	}
	static, err := guardrails.Scan(ctx, root, []string{"secret", "local-path"})
	if err != nil {
		add("governance-security", "fail", "governance-security-unavailable", nil)
		return value, err
	}
	if static.Status == "pass" {
		add("governance-security", "pass", "native-secret-and-path-scans", nil)
	} else {
		add("governance-security", "fail", "governance-security-findings", nil)
	}
	subject, err := source.CaptureGuardSubject(ctx, root, options.GitPath, options.Operation)
	if err != nil {
		add("git-subject", "fail", "git-subject-unavailable", nil)
		return value, err
	}
	value.Subject = subject.Review.Fingerprint
	add("git-subject", "pass", "final-git-object-subject", nil)
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	protection, readErr := localenv.ReadSnapshot(store)
	protected := protection.Paths
	closeErr := store.Close()
	if readErr != nil || closeErr != nil {
		add("local-env-safety-registry", "fail", "local-env-registry-unreadable", nil)
	} else {
		add("local-env-safety-registry", "pass", "local-env-protection-loaded", nil)
	}
	var unitFence *repositoryunits.StagedResult
	if options.Operation == "commit" {
		units, unitErr := repositoryunits.CheckStaged(ctx, root, options.GitPath)
		if unitErr != nil {
			add("repository-units", "fail", "repository-unit-check-unavailable", nil)
		} else {
			paths := []string{}
			for _, change := range units.Changes {
				if len(change.Problems) > 0 {
					paths = append(paths, change.Path)
				}
			}
			add("repository-units", units.Status, units.Code, paths)
			if units.Status == "pass" {
				unitFence = &units
			}
		}
		if len(subject.Paths) == 0 {
			add("staged-changes", "fail", "no-staged-changes", nil)
		} else {
			add("staged-changes", "pass", "staged-changes-present", nil)
		}
		if subject.WhitespaceClean {
			add("staged-diff-check", "pass", "staged-diff-clean", nil)
		} else {
			add("staged-diff-check", "fail", "staged-diff-invalid", nil)
		}
		failures := MessageFailures(options.Message, options.RequireMessage)
		status, code := "pass", "commit-message-detailed"
		if options.Message == nil && !options.RequireMessage {
			status, code = "warn", "commit-message-not-supplied"
		}
		if len(failures) > 0 {
			status, code = "fail", "commit-message-insufficient"
		}
		add("commit-message", status, code, nil)
		value.Checks[len(value.Checks)-1].Failures = failures
	}
	sensitive := []string{}
	impact := []string{}
	coverageFence := ""
	for _, path := range subject.Paths {
		if SensitivePath(path, protected) {
			sensitive = append(sensitive, path)
		}
		object := subject.Objects[path]
		previous := subject.PreviousObjects[path]
		if verificationplan.GitImpact(path, previous.Kind, previous.Mode, object.Kind, object.Mode) {
			impact = append(impact, path)
		}
	}
	if len(sensitive) > 0 {
		add("git-sensitive-paths", "fail", "sensitive-path-staged", sensitive)
	} else {
		add("git-sensitive-paths", "pass", "no-sensitive-paths", nil)
	}
	if len(subject.AddedSecretPaths) > 0 {
		add("git-secret-scan", "fail", "added-credential-detected", subject.AddedSecretPaths)
	} else {
		add("git-secret-scan", "pass", "no-added-credentials", nil)
	}
	review, reviewErr := control.CheckGitReview(ctx, root, subject)
	if reviewErr != nil {
		add("independent-review", "warn", "independent-review-evidence-unavailable", nil)
	} else {
		add("independent-review", review.Status, review.Code, review.DeltaPaths)
	}
	if len(subject.Paths) > 0 {
		paths := subject.Paths
		if options.Strict && options.Operation == "commit" {
			paths = impact
		}
		if len(paths) > 0 {
			coverage, coverageErr := claim.CoverGitSubject(ctx, root, subject, paths, options.Strict && options.Operation == "commit", time.Now().UTC())
			status, code := coverage.Status, coverage.Code
			if coverageErr != nil {
				status = "warn"
				if code == "" {
					code = "evidence-unavailable"
				}
			}
			if status != "pass" && options.Strict && options.Operation == "commit" {
				status = "fail"
			}
			add("evidence-freshness", status, code, append(coverage.Uncovered, coverage.Mismatched...))
			if status == "pass" {
				coverageFence = coverage.Fence
				for _, proof := range coverage.Evidence {
					value.ClaimProofs = append(value.ClaimProofs, proof.Proof)
				}
			}
		} else {
			add("evidence-freshness", "pass", "targeted-metadata-only-index", nil)
		}
	}
	// The plan recommends checks; strict observed-source/index evidence above
	// stays independent and is never replaced by selected-path reuse.
	plan, planErr := claim.BuildGuardVerificationPlan(ctx, root, options.GitPath, subject)
	planFence := ""
	if planErr != nil || plan.Subject != subject.Review.Fingerprint {
		status := "warn"
		if options.Strict && options.Operation == "commit" {
			status = "fail"
		}
		add("verification-plan", status, "verification-plan-unavailable-or-subject-changed", nil)
	} else {
		status := "pass"
		if plan.Decision == "rerun" {
			status = "warn"
			if options.Strict && options.Operation == "commit" {
				status = "fail"
			}
		}
		add("verification-plan", status, plan.Code, append(append([]string{}, plan.Impact...), plan.NonImpact...))
		planFence = plan.Fence
		value.activityPlan = activityPlan(plan)
	}

	add("staged-set-drift", "warn", "staged-set-observation-pending-cli-finalization", nil)
	if beforeFinalGit != nil {
		if err := beforeFinalGit(); err != nil {
			return value, err
		}
	}

	if unitFence != nil {
		if err := repositoryunits.ValidateStaged(ctx, root, *unitFence); err != nil {
			add("repository-unit-fence", "fail", "repository-unit-changed-at-terminal-boundary", nil)
			value.ClaimProofs = []string{}
		}
	}
	if planFence != "" {
		if err := claim.ValidatePlanFence(ctx, root, planFence, plan.Reuse.RecordIDs...); err != nil {
			status := "warn"
			if options.Strict && options.Operation == "commit" {
				status = "fail"
			}
			add("verification-plan-fence", status, "verification-plan-evidence-changed", nil)
		}
	}
	if coverageFence != "" {
		if err := claim.ValidateGitArtifacts(ctx, root, coverageFence, value.ClaimProofs); err != nil {
			status := "warn"
			if options.Strict && options.Operation == "commit" {
				status = "fail"
			}
			add("evidence-artifacts", status, "selected-evidence-changed-at-terminal-boundary", nil)
			value.ClaimProofs = []string{}
		}
		if err := claim.ValidateGitFence(ctx, root, coverageFence); err != nil {
			status := "warn"
			if options.Strict && options.Operation == "commit" {
				status = "fail"
			}
			add("evidence-fence", status, "evidence-changed-during-final-git-scan", nil)
			value.ClaimProofs = []string{}
		} else {
			add("evidence-fence", "pass", "evidence-unchanged-at-terminal-boundary", nil)
		}
	}
	if afterSlowChecks != nil {
		if err := afterSlowChecks(); err != nil {
			return value, err
		}
	}
	impactCheck, impactErr := changeimpact.CheckCommit(ctx, root, subject)
	if impactErr != nil {
		add("change-impact", "warn", "change-impact-check-unavailable", nil)
	} else {
		add("change-impact", impactCheck.Status, impactCheck.Code, impactCheck.Paths)
	}
	if err := source.ConfirmGuardContent(ctx, root, options.GitPath, subject); err != nil {
		add("final-git-subject", "fail", "git-subject-changed-during-guard", nil)
		value.ClaimProofs = []string{}
	} else {
		add("final-git-subject", "pass", "git-subject-unchanged", nil)
	}
	if unitFence != nil {
		if err := repositoryunits.ValidateStagedArtifacts(ctx, *unitFence); err != nil {
			add("repository-unit-artifacts", "fail", "repository-unit-artifacts-changed", nil)
			value.ClaimProofs = []string{}
		}
	}
	if coverageFence != "" {
		if err := claim.ValidateGitArtifactsOnly(ctx, root, coverageFence, value.ClaimProofs); err != nil {
			status := "warn"
			if options.Strict && options.Operation == "commit" {
				status = "fail"
			}
			add("evidence-terminal-artifacts", status, "evidence-changed-after-final-git-scan", nil)
			value.ClaimProofs = []string{}
		}
	}
	if err := validateProtection(root, protection); err != nil {
		add("local-env-safety-fence", "fail", "local-env-registry-changed-at-terminal-boundary", nil)
		value.ClaimProofs = []string{}
	}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	if value.Status == "pass" {
		value.observation = &observationCandidate{Subject: subject, Fence: coverageFence, Strict: options.Strict, GitPath: options.GitPath, Units: unitFence, Protection: protection, GitIndex: options.GitIndex}
	}
	return value, nil
}

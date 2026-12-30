package commitguard

import (
	"context"
	"errors"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/usageinsights/observation"
	"github.com/lcgyl/tenetora/internal/verificationplan"
)

func activityPlan(plan verificationplan.Plan) *observation.Plan {
	return &observation.Plan{ID: observation.PlanID(plan), Decision: plan.Decision, Eligible: plan.Reuse.Eligible && plan.Decision == "reuse", CheckStatus: "pass", ClaimProofs: []string{}}
}

// ObserveActivity runs only after the actual CLI has finalized message-file,
// guard and staged-set Observe fences. It does not change their decision,
// eligibility or authority formats, even if ordinary activity storage fails.
func ObserveActivity(ctx context.Context, root string, result Result) Result {
	store, err := safeio.Open(root)
	if err != nil {
		result.Activity = &observation.Outcome{Status: "unconfirmed"}
		return result
	}
	defer store.Close()
	return observeActivityAt(ctx, store, result, nil)
}

// ObserveActivityChecked retains the caller's original Store and identity
// fence through the history append lock. Secondary observation failure retains
// the already finalized guard/output result and reports unconfirmed activity.
func ObserveActivityChecked(ctx context.Context, store *safeio.Store, result Result, fence func() error) Result {
	if store == nil || fence == nil {
		return unconfirmedGuardActivity(result)
	}
	return observeActivityAt(ctx, store, result, fence)
}

func unconfirmedGuardActivity(result Result) Result {
	result.Activity = &observation.Outcome{Status: "unconfirmed"}
	result.Limitations = append(result.Limitations, "secondary-activity-unconfirmed; original-guard-outcome-retained")
	return result
}

func observeActivityAt(ctx context.Context, store *safeio.Store, result Result, fence func() error) Result {
	originalFence := fence
	if result.gitIndex != nil {
		fence = func() error {
			if originalFence != nil {
				if err := originalFence(); err != nil {
					return err
				}
			}
			return result.gitIndex.Validate(ctx)
		}
	}
	if fence != nil {
		if err := fence(); err != nil {
			return unconfirmedGuardActivity(result)
		}
	}
	guard := &observation.Guard{Action: result.Operation, Status: result.Status, Evaluated: result.Subject != ""}
	if !guard.Evaluated {
		guard.Status = "error"
	}
	if guard.Status == "fail" {
		for _, check := range result.Checks {
			if check.Status == "fail" && observation.FeedbackCheck(check.Name) && !slices.Contains(guard.FailedChecks, check.Name) {
				guard.FailedChecks = append(guard.FailedChecks, check.Name)
				if len(guard.FailedChecks) == 3 {
					break
				}
			}
		}
	}
	planSHA := ""
	if result.activityPlan != nil {
		plan := *result.activityPlan
		plan.ClaimProofs = []string{}
		if result.Status != "pass" {
			plan.Eligible = false
			plan.CheckStatus = "fail"
		}
		for _, check := range result.Checks {
			if slices.Contains([]string{"verification-plan", "verification-plan-fence", "evidence-freshness", "evidence-artifacts", "evidence-fence", "evidence-terminal-artifacts"}, check.Name) && check.Status != "pass" {
				plan.Eligible = false
				plan.CheckStatus = check.Status
				if plan.CheckStatus != "fail" {
					plan.CheckStatus = "warn"
				}
			}
		}
		if plan.Eligible {
			plan.ClaimProofs = slices.Clone(result.ClaimProofs)
			if plan.ClaimProofs == nil {
				plan.ClaimProofs = []string{}
			}
		}
		guard.Plan = &plan
		planSHA = plan.ID
	}
	event := observation.Event{Type: "guard-action", Source: observation.QuerySource("git-guard", guard, result.Subject, planSHA), QueryFinalized: true, Guard: guard}
	var activity observation.Outcome
	var err error
	if fence != nil {
		activity, err = observation.RecordChecked(ctx, store, event, fence)
	} else {
		activity, err = observation.Record(ctx, store, event)
	}
	result.Activity = &activity
	if err != nil {
		result.Limitations = append(result.Limitations, "secondary-activity-unconfirmed; original-guard-outcome-retained")
	}
	return result
}

// ValidateResultIndex is the explicit selected-index fence at wrapper output.
// Default results have no selected index and retain their existing behavior.
func ValidateResultIndex(ctx context.Context, result Result) error {
	if result.gitIndex == nil {
		return nil
	}
	if result.Operation != "commit" {
		return errors.New("explicit Git index selection only supports commit")
	}
	return result.gitIndex.Validate(ctx)
}

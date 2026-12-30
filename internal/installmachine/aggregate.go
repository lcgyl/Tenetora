package installmachine

import "github.com/lcgyl/tenetora/internal/installunit"

func confirmedMachineUnit(result installunit.Result) bool {
	validStatus := result.Status == "FULL" || result.Status == "PENDING_TRUST" ||
		result.Status == "SKILLS_ONLY" && result.Capability == "SKILLS_ONLY" || nativeDSHResult(result)
	return validStatus && result.OperationCommitted && result.Postflight == "pass" &&
		!result.RecoveryRequired && result.Error == ""
}

func nativeDSHResult(result installunit.Result) bool {
	return result.Status == "HOST_LIMITED" && result.Tool == "dsh" && result.Capability == "ACTIVE_PARTIAL"
}

// aggregateStatus reports whether the requested business scope was applied.
// It never derives a machine terminal decision or durability from status text.
func aggregateStatus(units []UnitOutcome, dryRun bool) (status string, changed int) {
	if len(units) == 0 {
		return "BLOCKED", 0
	}
	failed, pending := false, false
	for _, unit := range units {
		if unit.Changed {
			changed++
		}
		if unit.ReturnCode != 0 || unit.Error != "" || unit.Result.Error != "" || unit.RecoveryRequired || unit.Result.RecoveryRequired {
			failed = true
			continue
		}
		if dryRun {
			if unit.Status != "DRY_RUN" || unit.Changed || unit.Result.Installed != 0 || unit.Result.Updated != 0 {
				failed = true
			}
			continue
		}
		if unit.Kind == "governance" && unit.ValidatedKeep && unit.Status == "READY" {
			continue
		}
		if unit.Kind == "governance" && unit.Status == "FULL" && unit.GovernanceStatus == "prepared" && unit.Changed {
			continue
		}
		if !unit.Result.OperationCommitted || unit.Result.Postflight != "pass" {
			failed = true
			continue
		}
		switch unit.Status {
		case "FULL":
		case "SKILLS_ONLY":
			failed = failed || unit.Result.Capability != "SKILLS_ONLY"
		case "HOST_LIMITED":
			failed = failed || !nativeDSHResult(unit.Result)
		case "PENDING_TRUST":
			pending = true
		default:
			failed = true
		}
	}
	if failed {
		if changed != 0 {
			return "PARTIAL", changed
		}
		return "BLOCKED", changed
	}
	if dryRun {
		return "DRY_RUN", changed
	}
	if pending {
		return "PENDING_TRUST", changed
	}
	return "FULL", changed
}

package validation

import (
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/history"
)

func (v *validator) nativeHistory() bool {
	retained, err := history.ReadRetained(v.ctx, v.store)
	if err != nil {
		switch {
		case errors.Is(err, history.ErrView):
			v.add("native-history-view-needs-rebuild", history.Directory, "native history derived view requires rebuilding; retained records are preserved")
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "native-history", Status: "failed", Code: "derived-view-needs-rebuild"})
		case errors.Is(err, history.ErrInvalid):
			v.add("invalid-native-history", history.Directory, "native history contains invalid or conflicting retained data; preserve it for inspection")
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "native-history", Status: "failed", Code: "retained-data-invalid"})
		default:
			// Includes a missing native platform/lock capability, an unreadable
			// file, cancellation and a reached domain retention bound. None is
			// evidence that retained user data is corrupt or may be erased.
			v.blocked = true
			v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "native-history", Status: "unverified", Code: "domain-read-unavailable"})
			v.result.Limitations = append(v.result.Limitations, "native history could not be fully observed within its domain capability and budget; dependent state checks are blocked")
		}
		return false
	}
	status := "passed"
	if retained.Status == "missing" {
		status = "not-present"
	}
	v.result.StateChecks = append(v.result.StateChecks, StateCheck{Name: "native-history", Status: status})
	v.result.NativeHistoryEvents, v.result.NativeHistoryArchives = retained.Retained, retained.Archives
	for _, event := range retained.Events {
		if v.ctx.Err() != nil {
			return false
		}
		// Scan the verified logical record, not compressed bytes. This retains
		// the original content checks without imposing ordinary text budgets
		// on valid domain segments or granting a directory-wide exception.
		raw, err := json.Marshal(event)
		if err != nil {
			v.blocked = true
			v.result.Limitations = append(v.result.Limitations, "verified native event content could not be observed; validation is blocked")
			return false
		}
		for _, code := range scanText(string(raw)) {
			v.add(code, history.Directory, code)
		}
	}
	return true
}

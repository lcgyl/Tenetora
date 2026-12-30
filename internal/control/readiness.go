package control

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type DebtInspection struct {
	UnavailableTotal     int               `json:"unavailable_total"`
	Cleared              int               `json:"cleared"`
	Unavailable          int               `json:"unavailable"`
	Dispatches           int               `json:"dispatches"`
	NonReviewUnavailable int               `json:"non_review_unavailable"`
	Resolutions          map[string]string `json:"resolutions"`
	OpenDispatchIDs      []string          `json:"open_dispatch_ids"`
	Fence                string            `json:"-"`
}

// InspectReviewDebt consumes the same authenticated retained debt ledger as
// production review. It does not recreate debts from a bounded telemetry view
// and does not turn unavailable scouts/implementers into reviewer obligations.
func InspectReviewDebt(ctx context.Context, root string) (DebtInspection, error) {
	value := DebtInspection{Resolutions: map[string]string{}, OpenDispatchIDs: []string{}}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	var retained history.Snapshot
	record, err := loadControlQuery(ctx, store, &value.Fence, &retained)
	if err != nil {
		return value, err
	}
	controlEvents := []string{}
	for _, event := range retained.Events {
		if !strings.HasPrefix(event.Body.Kind, "control-state-candidate-") {
			continue
		}
		var fields map[string]json.RawMessage
		var revision uint64
		if event.Body.Kind != "control-state-candidate-v8" || strictjson.Decode(event.Body.Data, &fields) != nil || strictjson.Decode(fields["revision"], &revision) != nil || revision == 0 {
			return value, errors.New("retained control history has no matching current state; preserve evidence and recover explicitly")
		}
		controlEvents = append(controlEvents, event.SHA256)
	}
	value.Fence = bytesDigest(mustJSON([]any{value.Fence, controlEvents}))
	value.Dispatches, value.UnavailableTotal = len(record.Dispatches), len(record.Debts)
	for _, debt := range record.Debts {
		if debt.ResolvedBy == "" {
			value.OpenDispatchIDs = append(value.OpenDispatchIDs, debt.DispatchID)
		} else {
			value.Resolutions[debt.DispatchID] = debt.ResolvedBy
			value.Cleared++
		}
	}
	for _, dispatch := range record.Dispatches {
		if dispatch.Status == "unavailable" && dispatch.Role != "code-reviewer" {
			value.NonReviewUnavailable++
		}
	}
	sort.Strings(value.OpenDispatchIDs)
	value.Unavailable = len(value.OpenDispatchIDs)
	return value, ctx.Err()
}

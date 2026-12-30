package claim

import (
	"context"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// StateSummary reports the latest native claim observation for an exact owner
// and task. Its fields are diagnostic and confer no execution authority.
type StateSummary struct {
	Status      string `json:"status"`
	Kind        string `json:"claim_kind,omitempty"`
	Proof       string `json:"claim_proof,omitempty"`
	CommandHash string `json:"command_hash,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func LatestStateSummary(ctx context.Context, store *safeio.Store, journal history.Snapshot, owner, task string, now time.Time) (StateSummary, error) {
	out := StateSummary{Status: "none"}
	if owner == "" {
		return out, nil
	}
	for i := len(journal.Events) - 1; i >= 0; i-- {
		event := journal.Events[i]
		if event.Body.Kind != eventKind || event.Body.OwnerID != owner {
			continue
		}
		meta, err := decodeMetadata(event.Body.Data)
		if err != nil {
			return out, err
		}
		body, _, err := readRecord(store, meta.ID)
		if err != nil {
			return out, err
		}
		if body.Task.ID != task {
			continue
		}
		fact, err := InspectHistory(ctx, store, meta.ID, now)
		if err != nil {
			return out, err
		}
		out = StateSummary{Status: fact.Status, Kind: fact.Kind, CommandHash: body.CommandSHA256}
		if fact.CurrentValid {
			out.Proof = meta.ID
		} else if out.Status == "passed" {
			out.Status = "failed"
			out.Reason = fact.CurrentReasonCode
		}
		return out, nil
	}
	return out, nil
}

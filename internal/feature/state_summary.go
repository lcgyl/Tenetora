package feature

import (
	"context"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// StateSummary describes recorded feature state for a derived project view.
type StateSummary struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// ReadStateSummary uses the same committed state reader as feature status.
func ReadStateSummary(ctx context.Context, store *safeio.Store) ([]StateSummary, string, error) {
	value, digest, err := readState(ctx, store)
	if err != nil {
		return nil, "", err
	}
	entries := make([]StateSummary, 0, len(value.Features))
	for _, entry := range value.Features {
		entries = append(entries, StateSummary{ID: entry.ID, Status: entry.Status})
	}
	return entries, digest, nil
}

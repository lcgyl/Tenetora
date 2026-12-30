package alignment

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Inspection contains only namespace health, never task text or authority.
// Initialized is false, with no error, when the native namespace is absent.
// A current pointer is an optional routing projection: a committed handoff
// remains valid after a crash before publishing that pointer.
type Inspection struct {
	Initialized    bool `json:"initialized"`
	CurrentPresent bool `json:"current_present"`
}

// Inspect validates the existing native alignment namespace without creating,
// repairing, expiring, or removing project resources. It shares the domain's
// production readers, including completion projection and retained handoff /
// route validation; Python state outside this namespace grants no authority.
// The existing writer lock serializes the snapshot without creating a lock or
// parent. Platforms without that native lock backend return an error rather
// than claiming a consistent snapshot.
func Inspect(ctx context.Context, store *safeio.Store, now time.Time) (Inspection, error) {
	result := Inspection{}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if store == nil || now.IsZero() {
		return result, errors.New("alignment inspection requires a store and observed current time")
	}
	kind, err := store.EntryKind(Directory)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil || !kind.IsDir() {
		return result, errors.New("native alignment namespace is unsafe or unavailable")
	}
	result.Initialized = true
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return result, fmt.Errorf("native alignment writer lock is missing or unavailable: %w", err)
	}
	defer release()
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return result, fmt.Errorf("native alignment format marker is missing or unreadable: %w", err)
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return result, fmt.Errorf("native alignment format marker is invalid: %w", err)
	}
	// This internal planning reader performs the complete retained namespace
	// validation, but publishes nothing. Do not call Sweep: even its preview
	// mode uses a creating lock and belongs to the maintenance path.
	if _, _, err := retentionPlan(ctx, store, now); err != nil {
		return result, err
	}
	if _, err := store.EntryKind(currentPath); err == nil {
		result.CurrentPresent = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return result, err
	}
	return result, ctx.Err()
}

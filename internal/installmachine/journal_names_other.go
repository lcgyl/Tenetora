//go:build !windows

package installmachine

import (
	"context"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func readMachineJournalNames(ctx context.Context, store *safeio.Store, prefix string, _ func(context.Context, string) error) ([]string, error) {
	return store.ReadRootNamesMatching(ctx, prefix, 10000, prefix+"active.json", ".descriptor.json", ".activation.json")
}

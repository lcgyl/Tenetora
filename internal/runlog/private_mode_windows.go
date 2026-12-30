//go:build windows

package runlog

import (
	"context"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// validatePrivateModes re-authenticates the run directory and both log files
// with the platform's real private proof instead of the displayed mode bits.
// Windows Lstat reports 0777/0666 for an owner-only DACL, so those bits are a
// projection, not evidence; the native DACL check is the proof.
func validatePrivateModes(ctx context.Context, store *safeio.Store, id string, pair Pair) error {
	if err := safeio.ValidatePrivateEntry(ctx, store, Directory(id), true); err != nil {
		return err
	}
	for _, record := range []Record{pair.Stdout, pair.Stderr} {
		if err := safeio.ValidatePrivateEntry(ctx, store, record.Path, false); err != nil {
			return err
		}
	}
	return nil
}

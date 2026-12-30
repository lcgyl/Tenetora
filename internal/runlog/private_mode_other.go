//go:build !windows

package runlog

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// validatePrivateModes asserts the exact POSIX private modes. POSIX mode bits
// are real access control, so they are accepted as the proof here.
func validatePrivateModes(ctx context.Context, store *safeio.Store, id string, pair Pair) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	directory, err := store.EntryKind(Directory(id))
	if err != nil || !directory.IsDir() || directory.Perm() != 0o700 {
		return errors.New("verification log directory is missing, redirected or has unsafe permissions")
	}
	for _, record := range []Record{pair.Stdout, pair.Stderr} {
		if err := ctx.Err(); err != nil {
			return err
		}
		mode, err := store.EntryKind(record.Path)
		if err != nil || !mode.IsRegular() || mode.Perm() != 0o600 {
			return errors.New("verification log is missing, redirected or has unsafe permissions")
		}
	}
	return ctx.Err()
}

var _ fs.FileMode

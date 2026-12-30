package nativeinstall

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

func installWithPolicy(ctx context.Context, source, home, expected string, beforeActivate func() error, keepCurrent bool) (Result, error) {
	if publication, _ := ctx.Value(freshPublisherKey{}).(freshPublisher); publication.issue != nil && publication.previous != nil && publication.previous.Skeleton == nil {
		// An issued legacy stage remains owned by its original transaction.
		// The absent home is not authority to begin a new current layout.
		return installStoreWindowsWithPolicy(ctx, source, home, expected, beforeActivate, nil, keepCurrent)
	}
	if publication, _ := ctx.Value(freshPublisherKey{}).(freshPublisher); publication.issue != nil && (publication.previous == nil || publication.previous.Skeleton != nil) {
		return installWindowsCurrentFresh(ctx, source, home, expected, beforeActivate, nil, keepCurrent)
	}
	if current, err := windowsCurrentHome(ctx, home); err != nil {
		return Result{}, err
	} else if current {
		return installWindowsCurrentExisting(ctx, source, home, expected, beforeActivate, nil, keepCurrent)
	}
	if _, err := os.Lstat(home); errors.Is(err, fs.ErrNotExist) {
		return installWindowsCurrentRuntime(ctx, source, home, expected, beforeActivate, keepCurrent)
	}
	if absolute, err := filepath.Abs(home); err == nil {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(absolute), windowsCurrentOriginName(absolute))); err == nil {
			return installWindowsCurrentRuntime(ctx, source, home, expected, beforeActivate, keepCurrent)
		}
	}
	return installStoreWindowsWithPolicy(ctx, source, home, expected, beforeActivate, nil, keepCurrent)
}

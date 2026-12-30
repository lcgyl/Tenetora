//go:build !windows

package maintenance

import "context"

func WithWindowsUninstallHandoff(ctx context.Context, _ UninstallOptions) (context.Context, func() error, error) {
	return ctx, func() error { return nil }, nil
}

func finishWindowsUninstallCleanup(context.Context, UninstallOptions, *UninstallResult) error {
	return nil
}

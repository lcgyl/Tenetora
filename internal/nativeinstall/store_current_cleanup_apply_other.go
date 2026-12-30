//go:build !windows

package nativeinstall

import "context"

func CleanupWindowsCurrentRelease(context.Context, string, string) (WindowsCurrentCleanupOutcome, error) {
	return WindowsCurrentCleanupOutcome{}, nil
}

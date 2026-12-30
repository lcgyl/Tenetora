//go:build !windows

package nativeinstall

import "context"

func installWithPolicy(ctx context.Context, source, home, expected string, beforeActivate func() error, keepCurrent bool) (Result, error) {
	return installStorePOSIXWithPolicy(ctx, source, home, expected, beforeActivate, nil, keepCurrent)
}

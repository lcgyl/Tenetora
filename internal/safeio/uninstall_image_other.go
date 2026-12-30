//go:build !windows

package safeio

import "context"

func CurrentWindowsImageID(context.Context) (string, error) {
	return "", ErrChanged
}

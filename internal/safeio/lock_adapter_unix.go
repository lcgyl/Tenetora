//go:build darwin || linux

package safeio

import (
	"context"
	"os"
)

func platformStoreLock(context.Context, *Store, *os.Root, string, bool, func() error, func(*os.File) error) (func() error, bool, error) {
	return nil, false, nil
}

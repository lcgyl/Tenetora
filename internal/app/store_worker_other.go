//go:build !windows

package app

import (
	"context"
	"io"
)

func runNativeStoreWorker(context.Context, []string, io.Writer, io.Writer) (bool, int) {
	return false, 0
}

//go:build windows

package safeio

import (
	"context"
	"os"
)

func createAttestedDirectory(ctx context.Context, parent *os.Root, name string, hooks *directoryCreateHooks) (*os.Root, error) {
	var beforeRoot func() error
	if hooks != nil {
		beforeRoot = hooks.afterNative
	}
	// This existing Windows adapter retains FILE_CREATE's actual new handle
	// and checks it through Root handoff; Unix's pathname handoff is not used.
	return createPrivateDirectoryBeforeRoot(ctx, parent, name, beforeRoot)
}

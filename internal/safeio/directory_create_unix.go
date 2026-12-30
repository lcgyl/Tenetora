//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"os"
)

func createAttestedDirectory(ctx context.Context, parent *os.Root, name string, hooks *directoryCreateHooks) (*os.Root, error) {
	if err := mutationContext(ctx); err != nil {
		return nil, err
	}
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	var hookErr error
	if hooks != nil && hooks.afterNative != nil {
		hookErr = hooks.afterNative()
	}
	// POSIX mkdir did not return an object descriptor. Do not Lstat/OpenRoot
	// a name now and turn that independently observed object into a creator.
	return nil, errors.Join(ErrDirectoryCreationUnattested, hookErr)
}

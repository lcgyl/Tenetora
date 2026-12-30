//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"os"
)

func createPrivateFile(ctx context.Context, parent *os.Root, name string, flags int) (*os.File, error) {
	if err := mutationContext(ctx); err != nil {
		return nil, err
	}
	if flags&(os.O_CREATE|os.O_EXCL) != os.O_CREATE|os.O_EXCL {
		return nil, errors.New("private file creation requires exclusive create flags")
	}
	return parent.OpenFile(name, flags, 0600)
}

func createPrivateDirectory(ctx context.Context, parent *os.Root, name string) (*os.Root, error) {
	return createPrivateDirectoryBeforeRoot(ctx, parent, name, nil)
}

func createPrivateDirectoryBeforeRoot(ctx context.Context, parent *os.Root, name string, beforeRoot func() error) (*os.Root, error) {
	if err := mutationContext(ctx); err != nil {
		return nil, err
	}
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	if beforeRoot != nil {
		if err := beforeRoot(); err != nil {
			return nil, &directoryRootError{err}
		}
	}
	before, err := parent.Lstat(name)
	if err != nil || !before.IsDir() || redirected(before) {
		return nil, &directoryRootError{errors.Join(ErrChanged, err)}
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, &directoryRootError{err}
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(before, actual) {
		return nil, &directoryRootError{errors.Join(ErrChanged, err, root.Close())}
	}
	return root, nil
}

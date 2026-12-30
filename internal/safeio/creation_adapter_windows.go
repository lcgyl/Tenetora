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
	const required = os.O_CREATE | os.O_EXCL
	var access uint32
	switch flags {
	case required | os.O_WRONLY:
		// FILE_GENERIC_WRITE plus identity-only READ_ATTRIBUTES; no read-data.
		access = 0x00120116 | windowsReadAttributes
	case required | os.O_RDWR:
		access = 0x00120089 | 0x00120116
	default:
		// In particular O_APPEND/O_SYNC/O_TRUNC are not silently ignored.
		return nil, errors.New("Windows private creation flags are unsupported; exclusive write-only/read-write creation is required")
	}
	file, _, err := windowsCreatePrivateChildAccessChecked(ctx, parent, name, false, access, nil)
	return file, err
}

func createPrivateDirectory(ctx context.Context, parent *os.Root, name string) (*os.Root, error) {
	return createPrivateDirectoryBeforeRoot(ctx, parent, name, nil)
}

func createPrivateDirectoryBeforeRoot(ctx context.Context, parent *os.Root, name string, beforeRoot func() error) (*os.Root, error) {
	created, id, err := windowsCreatePrivateChild(ctx, parent, name, true)
	if err != nil {
		return nil, err
	}
	if beforeRoot != nil {
		if err := beforeRoot(); err != nil {
			return nil, &directoryRootError{errors.Join(err, created.Close())}
		}
	}
	root, err := windowsOpenCreatedRoot(ctx, parent, name, created, id)
	closeErr := created.Close()
	if err != nil || closeErr != nil {
		if root != nil {
			closeErr = errors.Join(closeErr, root.Close())
		}
		return nil, &directoryRootError{errors.Join(err, closeErr)}
	}
	return root, nil
}

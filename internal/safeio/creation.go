package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// A confirmed directory creation followed by a failed Root handoff keeps the
// created scene. Fixed publication distinguishes this from a failed Mkdir just
// as it did before creation moved behind the platform adapter.
type directoryRootError struct{ cause error }

func (e *directoryRootError) Error() string { return e.cause.Error() }
func (e *directoryRootError) Unwrap() error { return e.cause }

func directoryRootFailed(err error) bool {
	var failure *directoryRootError
	return errors.As(err, &failure)
}

// Lock's injected opener remains the sole callback used by its race tests.
// Only the real production opener routes exclusive creation through the native
// private-child adapter; existing-name opens keep their original flags/mode.
func privateCreationOpener(ctx context.Context, parent *os.Root) func(string, int, fs.FileMode) (*os.File, error) {
	return func(name string, flags int, mode fs.FileMode) (*os.File, error) {
		if flags&os.O_CREATE == 0 {
			return parent.OpenFile(name, flags, mode)
		}
		if mode != 0600 {
			return nil, errors.New("private control-file creation requires mode 0600")
		}
		return createPrivateFile(ctx, parent, name, flags)
	}
}

// The expected Root is the original creation, never a late named selection.
func checkCreatedDirectory(parent *os.Root, name string, created *os.Root) error {
	expected, err := removalDirectoryID(created)
	if err != nil {
		return err
	}
	named, err := openInputDirectory(parent, name)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer named.Close()
	actual, err := removalDirectoryID(named)
	if err != nil || actual != expected {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

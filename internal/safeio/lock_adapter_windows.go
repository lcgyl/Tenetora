package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// A newly created lock stays live until a deny-DELETE handle to that same
// object has been validated. Never close the creator and bridge the gap using
// a recorded ID followed by a new pathname selection.
func openWindowsStoreLockFile(ctx context.Context, parent *os.Root, selectedParent *os.File, name string, create bool, afterCreate func(*os.File) error) (selected *os.File, returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var created *os.File
	if create {
		var err error
		created, err = createPrivateFile(ctx, parent, name, os.O_RDWR|os.O_CREATE|os.O_EXCL)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	if created == nil {
		return windowsOpenLeaf(selectedParent, name, 0x00120089|0x00120116, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	}
	defer func() {
		if err := created.Close(); err != nil {
			returned = errors.Join(returned, err)
			if selected != nil {
				returned = errors.Join(returned, selected.Close())
				selected = nil
			}
		}
	}()
	id, err := windowsHandleIdentity(created, false)
	if err != nil {
		return nil, err
	}
	// Bounded same-package fault seam. Production always passes nil.
	if afterCreate != nil {
		if err := afterCreate(created); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reopen, err := windowsProc("kernel32.dll", "ReOpenFile")
	if err != nil {
		return nil, err
	}
	h, _, callErr := reopen.Call(created.Fd(), 0x00120089|0x00120116, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	runtime.KeepAlive(created)
	if h == 0 || syscall.Handle(h) == syscall.InvalidHandle {
		return nil, windowsBOOLFailure(callErr)
	}
	file := os.NewFile(h, "original-private-lock")
	if file == nil {
		syscall.CloseHandle(syscall.Handle(h))
		return nil, os.ErrInvalid
	}
	fail := func(cause error) (*os.File, error) { return nil, errors.Join(cause, file.Close()) }
	if err := syscall.SetHandleInformation(syscall.Handle(h), syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		return fail(err)
	}
	actual, err := windowsHandleIdentity(file, false)
	if err != nil || actual != id {
		return fail(errors.Join(ErrChanged, err))
	}
	if _, err := publicationFileIDAt(parent, name, created); err != nil {
		return fail(err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return file, nil
}

func platformStoreLock(ctx context.Context, _ *Store, parent *os.Root, name string, create bool, beforeAcquire func() error, acquired func(*os.File) error) (func() error, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	root, err := parent.OpenRoot(".")
	if err != nil {
		return nil, true, err
	}
	selected, err := selectWindowsCreationParent(ctx, root)
	if err != nil {
		root.Close()
		return nil, true, err
	}
	closeParent := func() error { return errors.Join(selected.file.Close(), root.Close()) }
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, true, errors.Join(err, closeParent())
	}
	file, err := openWindowsStoreLockFile(ctx, root, selected.file, name, create, nil)
	if err != nil {
		return nil, true, errors.Join(err, closeParent())
	}
	fail := func(cause error) (func() error, bool, error) {
		return nil, true, errors.Join(cause, file.Close(), closeParent())
	}
	id, err := windowsHandleIdentity(file, false)
	if err != nil {
		return fail(errors.Join(ErrChanged, err))
	}
	check := func(checkCtx context.Context) error {
		if err := selected.check(checkCtx); err != nil {
			return err
		}
		actual, err := windowsHandleIdentity(file, false)
		if err != nil || actual != id {
			return errors.Join(ErrChanged, err)
		}
		if _, err := publicationFileIDAt(root, name, file); err != nil {
			return err
		}
		current, err := windowsCurrentUserSID()
		if err != nil {
			return err
		}
		equal, err := windowsEqualSID(user, current)
		if err != nil || !equal {
			return errors.Join(ErrChanged, err)
		}
		return windowsValidatePrivate(file, user)
	}
	if err := check(ctx); err != nil {
		return fail(err)
	}
	if beforeAcquire != nil {
		if err := beforeAcquire(); err != nil {
			return fail(err)
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		locked, err := tryLock(file)
		if err != nil {
			return fail(err)
		}
		if locked {
			if err := check(ctx); err != nil {
				return fail(err)
			}
			if acquired != nil {
				if err := acquired(file); err != nil {
					return fail(err)
				}
			}
			var once sync.Once
			var releaseErr error
			return func() error {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				once.Do(func() {
					releaseErr = errors.Join(check(context.Background()), windowsUnlock(file), file.Close(), closeParent())
				})
				return releaseErr
			}, true, nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fail(ctx.Err())
		case <-timer.C:
		}
	}
}

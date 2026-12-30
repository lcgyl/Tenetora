package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

// The supported directory barrier is local NTFS only. FS identity, the original
// directory object/namespace and actual normal flush are all required; a
// filesystem returning a no-op success cannot establish durability.
func windowsSyncDirectory(root *os.Root) (returned error) {
	return windowsSyncDirectoryChecked(root, nil)
}

// Bounded same-package fault stages. Production has no external trigger.
type windowsNamespaceBarrierHooks struct {
	beforeFlush func(*os.File) error
	afterFlush  func(*os.File) error
}

func windowsSyncDirectoryChecked(root *os.Root, hooks *windowsNamespaceBarrierHooks) (returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, err := windowsCurrentUserSID(); err != nil {
		return windowsBarrierUnavailable("actor-unavailable", err)
	}
	selected, err := selectWindowsCreationParent(context.Background(), root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return windowsSyncDirectoryRetained(root)
		}
		return windowsBarrierUnavailable("original-directory-unavailable ("+root.Name()+"):", err)
	}
	defer func() {
		if err := selected.file.Close(); err != nil {
			returned = windowsBarrierUnavailable("directory-close-unconfirmed", errors.Join(returned, err))
		}
	}()
	file, err := openWindowsWritableDirectory(selected.name)
	if err != nil {
		return windowsBarrierUnavailable("writable-directory-unavailable", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			returned = windowsBarrierUnavailable("directory-close-unconfirmed", errors.Join(returned, err))
		}
	}()
	actual, err := windowsHandleIdentity(file, true)
	if err != nil || actual != selected.id {
		return windowsBarrierUnavailable("directory-identity-changed", errors.Join(ErrChanged, err))
	}
	device, err := windowsQueryNamespaceDevice(file)
	if err != nil {
		return windowsBarrierUnavailable("filesystem-device-unavailable", err)
	}
	if !windowsNamespaceDeviceSupported(device) {
		return windowsBarrierUnavailable("requires-local-ntfs", nil)
	}
	if hooks != nil && hooks.beforeFlush != nil {
		if err := hooks.beforeFlush(file); err != nil {
			return windowsBarrierUnavailable("before-flush-unconfirmed", err)
		}
	}
	if err := selected.check(context.Background()); err != nil {
		return windowsBarrierUnavailable("directory-namespace-changed", err)
	}
	if err := windowsFlushNamespace(file); err != nil {
		return windowsBarrierUnavailable("normal-flush-unconfirmed", err)
	}
	if hooks != nil && hooks.afterFlush != nil {
		if err := hooks.afterFlush(file); err != nil {
			return windowsBarrierUnavailable("after-flush-unconfirmed", err)
		}
	}
	actual, err = windowsHandleIdentity(file, true)
	if err != nil || actual != selected.id {
		return windowsBarrierUnavailable("directory-identity-changed", errors.Join(ErrChanged, err))
	}
	after, err := windowsQueryNamespaceDevice(file)
	if err != nil || after != device {
		return windowsBarrierUnavailable("filesystem-device-changed", errors.Join(ErrChanged, err))
	}
	if err := selected.check(context.Background()); err != nil {
		return windowsBarrierUnavailable("directory-namespace-changed", err)
	}
	return nil
}

// Readers deliberately lack write access. Durability confirmation obtains it
// from the original object, verifies the same native identity and private
// profile, and preserves an actual API failure instead of changing the reader.
func windowsSyncDirectoryRetained(root *os.Root) error {
	file, id, err := windowsPinnedDirectory(root)
	if err != nil {
		return windowsBarrierUnavailable("retained-directory-unavailable", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.IsDir() || redirected(info) {
		return windowsBarrierUnavailable("retained-directory-invalid", err)
	}
	device, err := windowsQueryNamespaceDevice(file)
	if err != nil {
		return windowsBarrierUnavailable("filesystem-device-unavailable", err)
	}
	if !windowsNamespaceDeviceSupported(device) {
		return windowsBarrierUnavailable("requires-local-ntfs", nil)
	}
	if err := windowsFlushNamespace(file); err != nil {
		return windowsBarrierUnavailable("normal-flush-unconfirmed", err)
	}
	actual, err := windowsHandleIdentity(file, true)
	if err != nil || actual != id {
		return windowsBarrierUnavailable("directory-identity-changed", errors.Join(ErrChanged, err))
	}
	return nil
}

// ReOpenFile cannot grant GENERIC_WRITE on a directory handle on supported
// Windows releases. Open the same named directory directly, then bind it to
// the retained read handle by full native ID before any flush.
func openWindowsWritableDirectory(path string) (*os.File, error) {
	wide, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(wide,
		syscall.GENERIC_WRITE|windowsReadAttributes|windowsSynchronize,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), "writable-directory")
	if file == nil {
		syscall.CloseHandle(handle)
		return nil, os.ErrInvalid
	}
	if err := syscall.SetHandleInformation(handle, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

func syncHeldPublication(original *os.File) (returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, err := windowsCurrentUserSID(); err != nil {
		return err
	}
	id, err := publicationHandleID(original)
	if err != nil {
		return err
	}
	reopen, err := windowsProc("kernel32.dll", "ReOpenFile")
	if err != nil {
		return err
	}
	h, _, callErr := reopen.Call(original.Fd(), syscall.GENERIC_WRITE|windowsReadAttributes|windowsReadControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	runtime.KeepAlive(original)
	if h == 0 || syscall.Handle(h) == syscall.InvalidHandle {
		return windowsBOOLFailure(callErr)
	}
	file := os.NewFile(h, "original-publication-durability")
	if file == nil {
		syscall.CloseHandle(syscall.Handle(h))
		return os.ErrInvalid
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	actual, err := publicationHandleID(file)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	if err := applyPublicationMode(file, 0600); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	actual, err = publicationHandleID(original)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

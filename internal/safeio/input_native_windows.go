//go:build windows

package safeio

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

func inputInitialIdentity(fs.FileInfo, string) error {
	// The initial pathname metadata is a kind hint, not a Windows identity
	// carrier. Selection is the non-reparse native open plus full named/handle
	// ID comparison. This does not upgrade any caller's stale FileInfo.
	return nil
}

func openInputLeaf(parent *os.Root, name string, purpose InputPurpose) (*os.File, error) {
	root, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	access := uint32(1 | windowsReadAttributes) // FILE_READ_DATA, no ACL query for ordinary input.
	if purpose == InputPrivateState {
		access |= windowsReadControl
	}
	return windowsOpenLeaf(root, name, access, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
}

func validateInputPurpose(file *os.File, _ fs.FileInfo, purpose InputPurpose) error {
	if purpose == InputAuthored {
		return nil
	}
	if purpose != InputPrivateState {
		return errors.New("unknown selected input purpose")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	return windowsValidatePrivate(file, user)
}

func openInputNamedDirectory(path string) (*os.File, error) {
	wide, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(wide, windowsReadAttributes, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	if file == nil {
		syscall.CloseHandle(handle)
		return nil, os.ErrInvalid
	}
	return file, nil
}

func openInputDirectory(parent *os.Root, name string) (*os.Root, error) {
	return openWindowsInputDirectory(parent, name, false)
}

func openSharedInputDirectory(parent *os.Root, name string) (*os.Root, error) {
	return openWindowsInputDirectory(parent, name, true)
}

func openWindowsInputDirectory(parent *os.Root, name string, shared bool) (*os.Root, error) {
	from, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer from.Close()
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE)
	if shared {
		share |= syscall.FILE_SHARE_DELETE
	}
	access := uint32(windowsReadAttributes)
	if !shared {
		// Windows metadata-only opens bypass the intended sharing conflict.
		// Include FILE_LIST_DIRECTORY for an ordinary parent selection so
		// excluding FILE_SHARE_DELETE is enforced against a live DELETE
		// creator. The explicit shared-input metadata path stays unchanged.
		access |= 1
	}
	selected, err := windowsOpenLeaf(from, name, access, windowsFileOpen, windowsDirectoryFile, share, nil)
	if err != nil {
		return nil, err
	}
	defer selected.Close()
	id, err := windowsHandleIdentity(selected, true)
	if err != nil {
		return nil, err
	}
	directory, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, actualID, err := windowsPinnedDirectory(directory)
	if actual != nil {
		actual.Close()
	}
	if err != nil || actualID != id {
		directory.Close()
		return nil, errors.Join(ErrChanged, err)
	}
	return directory, nil
}

//go:build windows

package safeio

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func windowsCheckNativeName(parent *os.File, name, id string) (returned error) {
	named, err := windowsOpenLeaf(parent, name, windowsReadAttributes, windowsFileOpen, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer func() { returned = errors.Join(returned, named.Close()) }()
	actual, err := publicationHandleID(named)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func windowsCheckNativeAbsent(parent *os.File, name string) error {
	file, err := windowsOpenLeaf(parent, name, windowsReadAttributes, windowsFileOpen, 0,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	return errors.Join(ErrChanged, file.Close())
}

func windowsStoreNamedID(parent *os.Root, name, id string) (returned error) {
	root, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	return windowsCheckNativeName(root, name, id)
}

// moved is separate from returned: a namespace syscall can have completed even
// when a later original-handle Close fails. The caller updates its known name
// and preserves publication/commit facts before propagating that close failure.
func windowsStoreNamespace(source, destination *os.Root, oldname, newname string, original *os.File, id string) (moved bool, returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if original == nil {
		return false, ErrChanged
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return false, err
	}
	if err = windowsValidatePrivate(original, user); err != nil {
		return false, fmt.Errorf("namespace original profile: %w", err)
	}
	if _, err = windowsLeaf(oldname); err != nil {
		return false, err
	}
	if _, err := windowsLeaf(newname); err != nil {
		return false, err
	}
	from, fromID, err := windowsPinnedDirectory(source)
	if err != nil {
		return false, fmt.Errorf("namespace source pin: %w", err)
	}
	defer func() { returned = errors.Join(returned, from.Close()) }()
	to, toID, err := windowsPinnedDirectory(destination)
	if err != nil {
		return false, fmt.Errorf("namespace destination pin: %w", err)
	}
	defer func() { returned = errors.Join(returned, to.Close()) }()
	info, err := original.Stat()
	if err != nil {
		return false, fmt.Errorf("namespace original stat: %w", err)
	}
	if redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
		return false, errors.Join(ErrChanged, err)
	}
	originalID, err := publicationHandleID(original)
	if err != nil || originalID != id {
		return false, errors.Join(ErrChanged, err)
	}
	options := uint32(windowsNonDirectory)
	if info.IsDir() {
		options = windowsDirectoryFile
	}
	// The retained original handle deliberately carries only read-control and
	// attribute access, so a ReOpenFile cannot widen it to DELETE. Open a
	// fresh DELETE handle relative to the retained original parent; deny DELETE
	// sharing while checking the same live object and performing one rename.
	file, err := windowsOpenLeaf(from, oldname, 0x00010000|windowsReadAttributes|windowsReadControl,
		windowsFileOpen, options, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	if err != nil {
		return false, fmt.Errorf("original rename handle: %w", err)
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	actual, err := publicationHandleID(file)
	if err != nil {
		return false, fmt.Errorf("rename handle identity: %w", err)
	}
	if actual != id {
		return false, errors.Join(ErrChanged, err)
	}
	if err = windowsCheckNativeName(from, oldname, id); err != nil {
		return false, err
	}
	if err = windowsValidatePrivate(file, user); err != nil {
		return false, err
	}
	actualFrom, fe := windowsHandleIdentity(from, true)
	actualTo, te := windowsHandleIdentity(to, true)
	if fe != nil || te != nil || actualFrom != fromID || actualTo != toID {
		return false, errors.Join(ErrChanged, fe, te)
	}
	return windowsRenameOriginal(from, to, oldname, newname, file, id)
}

func windowsRenameOriginal(from, to *os.File, oldname, newname string, file *os.File, id string) (moved bool, returned error) {
	text, err := windowsLeaf(newname)
	if err != nil {
		return false, err
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return false, err
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return false, err
	}
	actual, err := publicationHandleID(file)
	if err != nil || actual != id {
		return false, errors.Join(ErrChanged, err)
	}
	if err := windowsCheckNativeName(from, oldname, id); err != nil {
		return false, err
	}
	value := windowsNameInformation{RootDirectory: syscall.Handle(to.Fd()), FileNameLength: uint32((len(text) - 1) * 2)}
	copy(value.FileName[:], text)
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return false, err
	}
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), 10)
	runtime.KeepAlive(value)
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	runtime.KeepAlive(file)
	if int32(uint32(status)) < 0 {
		return false, fmt.Errorf("original-handle no-replace rename syscall (status=0x%08x): %w", uint32(status), windowsNTError(status))
	}
	if int32(uint32(ios.Status)) < 0 {
		return false, fmt.Errorf("original-handle no-replace rename completion (status=0x%08x): %w", uint32(ios.Status), windowsNTError(ios.Status))
	}
	if status != 0 || ios.Status != 0 {
		return false, errors.New("original-handle rename did not complete synchronously")
	}
	moved = true
	if err = windowsCheckNativeName(to, newname, id); err != nil {
		return true, err
	}
	return true, windowsCheckNativeAbsent(from, oldname)
}

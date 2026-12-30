package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func sceneSecurity(file *os.File) (state string, returned error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return windowsSecuritySnapshot(file)
	}
	// Ordinary byte readers intentionally have no READ_CONTROL. Obtain only
	// that metadata right on this same retained file, never by a new pathname.
	profile, err := windowsReopenProfileHandle(file, windowsReadControl|windowsReadAttributes)
	if err != nil {
		return "", err
	}
	defer func() { returned = errors.Join(returned, profile.Close()) }()
	return windowsSecuritySnapshot(profile)
}

func selectSceneLink(context.Context, *os.Root, string) (*sceneEntry, error) {
	return nil, errors.New("Windows SDK output reparse data is not admitted for cleanup")
}
func checkSceneLink(context.Context, *os.Root, string, *sceneEntry) error { return ErrChanged }
func removeSceneEntry(ctx context.Context, parent *os.Root, name string, entry *sceneEntry) (returned error) {
	if err := entry.check(ctx, parent, name); err != nil {
		return err
	}
	top, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, top.Close()) }()
	options := uint32(windowsNonDirectory)
	if entry.directory() {
		options = windowsDirectoryFile
	}
	access := uint32(0x00010000 | windowsReadControl | windowsReadAttributes)
	if !entry.directory() {
		access |= 1
	}
	file, err := windowsOpenLeaf(top, name, access, windowsFileOpen, options, syscall.FILE_SHARE_READ, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	id, err := publicationHandleID(file)
	if err != nil || id != entry.id() {
		return errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(file)
	if err != nil || security != entry.security {
		return errors.Join(ErrChanged, err)
	}
	if err := windowsCheckNativeName(top, name, entry.id()); err != nil {
		return err
	}
	if !entry.directory() {
		size, sha, err := hashRetainedInput(file, 64*1024*1024)
		if err != nil || size != entry.input.size || sha != entry.input.sha {
			return errors.Join(ErrChanged, err)
		}
	}
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	flags := uint32(1 | 2)
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 64)
	runtime.KeepAlive(file)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if int32(uint32(ios.Status)) < 0 {
		return windowsNTError(ios.Status)
	}
	if status != 0 || ios.Status != 0 {
		return errors.New("original scene removal did not complete synchronously")
	}
	return nil
}

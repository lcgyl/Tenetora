//go:build windows

// Generic writes stay disabled. The operation gate admits only assembled
// private directory/lock/publication profiles and real native barriers.
package safeio

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

var errWindowsWriteIntegration = errors.New("Windows operation/profile is not supported yet: ordinary creation and general namespace writers remain disabled")

func writesSupported() error { return errWindowsWriteIntegration }
func nonblockingFlag() int   { return 0 }

// Reject every reparse point, including regular-looking dedup/cloud objects.
// This draft deliberately does not broaden the existing governance contract.
func redirected(info fs.FileInfo) bool {
	if info == nil || info.Mode()&(os.ModeSymlink|os.ModeIrregular|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
		return true
	}
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || data.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

// FileIdInfo supplies the full 128-bit ID, including on filesystems where the
// older ByHandleFileInformation's 64-bit index is insufficient.
type windowsIdentity struct {
	Volume uint64
	File   [16]byte
}

func (id windowsIdentity) String() string {
	return fmt.Sprintf("windows-v1-%016x-%x", id.Volume, id.File)
}

func windowsHandleIdentity(file *os.File, directory bool) (windowsIdentity, error) {
	var id windowsIdentity
	if file == nil {
		return id, os.ErrInvalid
	}
	handle := syscall.Handle(file.Fd())
	kind, err := syscall.GetFileType(handle)
	if err != nil || kind != syscall.FILE_TYPE_DISK {
		return id, errors.Join(err, errors.New("Windows governance handle is not a disk object"))
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return id, err
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return id, errors.New("Windows governance handle is reparse data or has the wrong kind")
	}
	proc, err := windowsProc("kernel32.dll", "GetFileInformationByHandleEx")
	if err != nil {
		return id, err
	}
	const fileIDInfo = 18
	r, _, callErr := proc.Call(uintptr(handle), fileIDInfo, uintptr(unsafe.Pointer(&id)), unsafe.Sizeof(id))
	runtime.KeepAlive(file)
	if r == 0 {
		return windowsIdentity{}, windowsBOOLFailure(callErr)
	}
	if id.Volume == 0 || id.File == [16]byte{} {
		return windowsIdentity{}, errors.New("filesystem did not provide a stable Windows file ID")
	}
	return id, nil
}

func removalDirectoryID(root *os.Root) (string, error) {
	if root == nil {
		return "", os.ErrInvalid
	}
	file, err := root.Open(".")
	if err != nil {
		return "", err
	}
	defer file.Close()
	id, err := windowsHandleIdentity(file, true)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func publicationFileID(fs.FileInfo) (string, error) {
	return "", errors.New("Windows publication identity requires a retained handle; fs.FileInfo.Sys omits FileIdInfo")
}

// publicationHandleID derives ownership from this live handle. It does not
// expose or replace Go's private FileInfo representation, which SameFile needs.
func publicationHandleID(file *os.File) (string, error) {
	if file == nil {
		return "", os.ErrInvalid
	}
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
		return "", ErrChanged
	}
	id, err := windowsHandleIdentity(file, info.IsDir())
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// publicationFileIDAt compares the current leaf to the original retained
// expected handle. A pathname FileInfo can defer its identity lookup until
// after replacement, so it is never accepted as the expected object carrier.
// The caller keeps expected open without concurrent Close throughout this call.
func publicationFileIDAt(parent *os.Root, name string, expected *os.File) (string, error) {
	return windowsFileIDAtSharing(parent, name, expected, false)
}

func inputSharedFileIDAt(parent *os.Root, name string, expected *os.File) (string, error) {
	return windowsFileIDAtSharing(parent, name, expected, true)
}

func windowsFileIDAtSharing(parent *os.Root, name string, expected *os.File, shared bool) (string, error) {
	defer func() { runtime.KeepAlive(expected) }()
	expectedID, err := publicationHandleID(expected)
	if err != nil {
		return "", errors.Join(ErrChanged, err)
	}
	rootFile, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return "", err
	}
	defer rootFile.Close()
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE)
	if shared {
		share |= syscall.FILE_SHARE_DELETE
	}
	file, err := windowsOpenLeaf(rootFile, name, windowsReadAttributes|windowsSynchronize, windowsFileOpen, 0, share, nil)
	if err != nil {
		return "", err
	}
	defer file.Close()
	actualID, err := publicationHandleID(file)
	if err != nil || actualID != expectedID {
		return "", errors.Join(ErrChanged, err)
	}
	return actualID, nil
}

func syncDirectory(root *os.Root) error {
	return windowsSyncDirectory(root)
}

// A synchronous, noninheritable disk handle owns one exclusive kernel range.
// Only the documented lock-violation result means busy; other errors surface.
func tryLock(file *os.File) (bool, error) {
	if _, err := windowsHandleIdentity(file, false); err != nil {
		return false, err
	}
	if err := syscall.SetHandleInformation(syscall.Handle(file.Fd()), syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		return false, err
	}
	proc, err := windowsProc("kernel32.dll", "LockFileEx")
	if err != nil {
		return false, err
	}
	var overlapped syscall.Overlapped
	r, _, callErr := proc.Call(file.Fd(), 0x1|0x2, 0, 1, 0, uintptr(unsafe.Pointer(&overlapped)))
	runtime.KeepAlive(file)
	if r != 0 {
		return true, nil
	}
	if errors.Is(callErr, syscall.Errno(33)) { // ERROR_LOCK_VIOLATION
		return false, nil
	}
	return false, windowsBOOLFailure(callErr)
}

func windowsUnlock(file *os.File) error {
	proc, err := windowsProc("kernel32.dll", "UnlockFileEx")
	if err != nil {
		return err
	}
	var overlapped syscall.Overlapped
	r, _, callErr := proc.Call(file.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&overlapped)))
	runtime.KeepAlive(file)
	if r == 0 {
		return windowsBOOLFailure(callErr)
	}
	return nil
}

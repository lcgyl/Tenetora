package safeio

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
)

// A readonly parent ACL does not prevent deletion through a child's DELETE
// right on Windows. Retain this original file without delete sharing while
// allowing the SDK to update declared transient data in place.
func protectSceneFileFromRemoval(entry *sceneEntry) (func() error, error) {
	proc, err := windowsProc("kernel32.dll", "ReOpenFile")
	if err != nil {
		return nil, err
	}
	h, _, callErr := proc.Call(entry.file.Fd(), uintptr(1|windowsReadControl|windowsReadAttributes), uintptr(syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE), uintptr(syscall.FILE_FLAG_OPEN_REPARSE_POINT))
	runtime.KeepAlive(entry.file)
	if h == ^uintptr(0) {
		return nil, windowsBOOLFailure(callErr)
	}
	if err := syscall.SetHandleInformation(syscall.Handle(h), syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		syscall.CloseHandle(syscall.Handle(h))
		return nil, err
	}
	file := os.NewFile(h, entry.file.Name())
	if file == nil {
		syscall.CloseHandle(syscall.Handle(h))
		return nil, os.ErrInvalid
	}
	id, err := publicationHandleID(file)
	security, securityErr := sceneSecurity(file)
	if err != nil || securityErr != nil || id != entry.id() || security != entry.security {
		return nil, errors.Join(ErrChanged, err, securityErr, file.Close())
	}
	acceptancetrace.Payload("sdk-original-delete-guard", map[string]any{"operation": "ReOpenFile", "id": id,
		"read": true, "share_read": true, "share_write": true, "share_delete": false, "win32": 0})
	return func() error {
		err := file.Close()
		message := ""
		if err != nil {
			message = err.Error()
		}
		acceptancetrace.Payload("sdk-original-delete-guard-close", map[string]any{"id": id, "error": message})
		return err
	}, nil
}

func protectSceneDirectory(file *os.File, entry *sceneEntry) (sceneDirectoryProtection, error) {
	wide, err := syscall.UTF16PtrFromString(sceneDirectoryNativePath(file.Name()))
	if err != nil {
		return sceneDirectoryProtection{}, err
	}
	h, err := syscall.CreateFile(wide, windowsReadControl|windowsReadAttributes|0x40000,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return sceneDirectoryProtection{}, err
	}
	if err := syscall.SetHandleInformation(h, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		syscall.CloseHandle(h)
		return sceneDirectoryProtection{}, err
	}
	control := os.NewFile(uintptr(h), file.Name())
	fail := func(err error) (sceneDirectoryProtection, error) {
		return sceneDirectoryProtection{}, errors.Join(err, control.Close())
	}
	id, err := publicationHandleID(control)
	if err != nil || id != entry.id() {
		return fail(errors.Join(ErrChanged, err))
	}
	security, err := sceneSecurity(control)
	if err != nil || security != entry.security {
		return fail(errors.Join(ErrChanged, err))
	}
	get, err := windowsProc("advapi32.dll", "GetSecurityInfo")
	if err != nil {
		return fail(err)
	}
	var allocation unsafe.Pointer
	status, _, _ := get.Call(control.Fd(), 1, 1|4, 0, 0, 0, 0, uintptr(unsafe.Pointer(&allocation)))
	runtime.KeepAlive(control)
	if status != 0 || allocation == nil {
		return fail(errors.Join(ErrChanged, syscall.Errno(status)))
	}
	original, err := windowsRelativeProfileDescriptor(allocation)
	syscall.LocalFree(syscall.Handle(uintptr(allocation)))
	if err != nil {
		return fail(err)
	}
	sid, err := windowsCurrentUserSID()
	if err != nil {
		return fail(err)
	}
	principal, err := sid.String()
	if err != nil {
		return fail(err)
	}
	readonly, err := windowsDescriptor("O:" + principal + "D:P(A;;0x001200a9;;;" + principal + ")")
	if err != nil {
		return fail(err)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(readonly)))
	raw, err := windowsRelativeProfileDescriptor(readonly)
	if err != nil {
		return fail(err)
	}
	apply := func(descriptor []byte) error {
		acl, err := windowsProfileACL(descriptor, 16)
		if err != nil || len(acl) == 0 || binary.LittleEndian.Uint16(descriptor[2:4])&0x1000 == 0 {
			return errors.Join(ErrChanged, err)
		}
		set, err := windowsProc("advapi32.dll", "SetSecurityInfo")
		if err != nil {
			return err
		}
		status, _, _ := set.Call(control.Fd(), 1, 0x80000004, 0, 0, uintptr(unsafe.Pointer(&acl[0])), 0)
		runtime.KeepAlive(control)
		runtime.KeepAlive(acl)
		if status != 0 {
			return syscall.Errno(status)
		}
		return nil
	}
	if err := apply(raw); err != nil {
		return fail(err)
	}
	return sceneDirectoryProtection{entry: entry, restore: func() error { return apply(original) }, close: control.Close}, nil
}

func sceneDirectoryNativePath(path string) string {
	path = filepath.Clean(strings.ReplaceAll(path, "/", `\`))
	if strings.HasPrefix(path, `\\?\`) {
		return path
	}
	if strings.HasPrefix(path, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(path, `\\`)
	}
	return `\\?\` + path
}

//go:build windows

package safeio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ABI layouts follow the pinned Go1.27.4 Windows syscall definitions.
// No internal Go import, reflection of private fields or absolute-path fallback.
type windowsUnicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

type windowsObjectAttributes struct {
	Length                   uint32
	RootDirectory            syscall.Handle
	ObjectName               *windowsUnicodeString
	Attributes               uint32
	SecurityDescriptor       unsafe.Pointer
	SecurityQualityOfService unsafe.Pointer
}

type windowsIOStatus struct {
	Status, Information uintptr
}

const (
	windowsReadAttributes = 0x00000080
	windowsReadControl    = 0x00020000
	windowsSynchronize    = 0x00100000
	windowsFileOpen       = 1
	windowsFileCreate     = 2
	windowsDirectoryFile  = 0x00000001
	windowsNonDirectory   = 0x00000040
)

func windowsLeaf(name string) ([]uint16, error) {
	parts, err := components(name)
	if err != nil || len(parts) != 1 || !filepath.IsLocal(name) || strings.ContainsAny(name, `<>"|*?`) {
		return nil, errors.New("Windows operation requires one canonical governance leaf")
	}
	text, err := syscall.UTF16FromString(name)
	if err != nil || len(text) > 256 {
		return nil, errors.New("Windows governance leaf is invalid or too long")
	}
	return text, nil
}

func windowsPinnedDirectory(parent *os.Root) (*os.File, windowsIdentity, error) {
	if parent == nil {
		return nil, windowsIdentity{}, os.ErrInvalid
	}
	file, err := parent.Open(".")
	if err != nil {
		return nil, windowsIdentity{}, err
	}
	id, err := windowsHandleIdentity(file, true)
	if err != nil {
		file.Close()
		return nil, windowsIdentity{}, err
	}
	return file, id, nil
}

// A native exclusive creation may succeed before handle checks or wrapping
// fail. Keep that possible target write even when no usable handle is returned.
type windowsCreationEffectError struct{ cause error }

func (e *windowsCreationEffectError) Error() string               { return e.cause.Error() }
func (e *windowsCreationEffectError) Unwrap() error               { return e.cause }
func (e *windowsCreationEffectError) TargetWritesUncertain() bool { return true }
func markWindowsCreationEffect(err error) error {
	if err == nil {
		return nil
	}
	var effect interface{ TargetWritesUncertain() bool }
	if errors.As(err, &effect) && effect.TargetWritesUncertain() {
		return err
	}
	return &windowsCreationEffectError{err}
}

// windowsOpenLeaf never reconstructs an absolute name from Root.Name. The
// caller retains and validates this exact parent handle through the operation.
// FILE_OPEN_REPARSE_POINT plus OBJ_DONT_REPARSE avoids following redirection;
// every caller must still reject a reparse attribute on the returned handle.
func windowsOpenLeaf(parent *os.File, name string, access, disposition, options, share uint32, descriptor unsafe.Pointer) (*os.File, error) {
	return windowsOpenLeafChecked(parent, name, access, disposition, options, share, descriptor, nil)
}
func windowsOpenLeafChecked(parent *os.File, name string, access, disposition, options, share uint32, descriptor unsafe.Pointer, afterNativeCreate func(syscall.Handle)) (result *os.File, returned error) {
	if parent == nil {
		return nil, os.ErrInvalid
	}
	text, err := windowsLeaf(name)
	if err != nil {
		return nil, err
	}
	unicode := windowsUnicodeString{Length: uint16((len(text) - 1) * 2), MaximumLength: uint16(len(text) * 2), Buffer: &text[0]}
	attributes := windowsObjectAttributes{RootDirectory: syscall.Handle(parent.Fd()), ObjectName: &unicode, Attributes: 0x40 | 0x1000, SecurityDescriptor: descriptor} // CASE_INSENSITIVE | DONT_REPARSE
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	proc, err := windowsProc("ntdll.dll", "NtCreateFile")
	if err != nil {
		return nil, err
	}
	var handle syscall.Handle
	var ios windowsIOStatus
	status, _, _ := proc.Call(uintptr(unsafe.Pointer(&handle)), uintptr(access|windowsSynchronize), uintptr(unsafe.Pointer(&attributes)), uintptr(unsafe.Pointer(&ios)), 0, syscall.FILE_ATTRIBUTE_NORMAL, uintptr(share), uintptr(disposition), uintptr(options|0x20|0x00200000), 0, 0)
	runtime.KeepAlive(parent)
	runtime.KeepAlive(text)
	runtime.KeepAlive(attributes)
	runtime.KeepAlive(descriptor)
	if disposition == windowsFileCreate && int32(uint32(status)) >= 0 {
		defer func() { returned = markWindowsCreationEffect(returned) }()
		if afterNativeCreate != nil {
			afterNativeCreate(handle)
		}
	}
	if int32(uint32(status)) < 0 {
		return nil, windowsNTError(status)
	}
	if status == 0x103 { // STATUS_PENDING cannot establish a completed open.
		if handle != 0 && handle != syscall.InvalidHandle {
			syscall.CloseHandle(handle)
		}
		return nil, errors.New("synchronous Windows open unexpectedly remained pending")
	}
	if handle == 0 || handle == syscall.InvalidHandle {
		return nil, errors.New("NtCreateFile returned no usable handle")
	}
	expected := uintptr(1) // FILE_OPENED
	if disposition == windowsFileCreate {
		expected = 2 // FILE_CREATED
	}
	if ios.Information != expected {
		syscall.CloseHandle(handle)
		return nil, errors.New("Windows open did not honor the selected creation disposition")
	}
	if err := syscall.SetHandleInformation(handle, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		syscall.CloseHandle(handle)
		return nil, err
	}
	file := os.NewFile(uintptr(handle), name)
	if file == nil {
		syscall.CloseHandle(handle)
		return nil, errors.New("Windows file handle could not be wrapped")
	}
	return file, nil
}

func windowsNTError(status uintptr) error {
	proc, err := windowsProc("ntdll.dll", "RtlNtStatusToDosError")
	if err != nil {
		return err
	}
	code, _, _ := proc.Call(uintptr(uint32(status)))
	if code == 0 {
		return errors.New("NT failure mapped to an invalid success code")
	}
	return syscall.Errno(code)
}

// windowsPrivateAt is a native primitive, not the public Store writer.
// The supplied parent must already be selected/pinned by its domain. Its named
// root/ancestor witness remains the domain's responsibility. This function
// accepts ONE leaf, authenticates its exact parent handle and supplies a private
// descriptor during FILE_CREATE (no create-then-chmod/public ACL interval).
func windowsPrivateAt(ctx context.Context, parent *os.Root, name string, directory, create bool) (*os.File, windowsIdentity, error) {
	return windowsPrivateAtSharing(ctx, parent, name, directory, create, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE)
}

func windowsPrivateAtSharing(ctx context.Context, parent *os.Root, name string, directory, create bool, share uint32) (*os.File, windowsIdentity, error) {
	var zero windowsIdentity
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	if _, err := windowsLeaf(name); err != nil {
		return nil, zero, err
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, zero, err
	}
	rootFile, rootID, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, zero, err
	}
	defer rootFile.Close()
	if err := windowsValidatePrivate(rootFile, user); err != nil {
		return nil, zero, err
	}
	var descriptor unsafe.Pointer
	if create {
		descriptor, err = windowsPrivateDescriptor(user)
		if err != nil {
			return nil, zero, err
		}
		defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	}
	const (
		fileGenericRead  = 0x00120089
		fileGenericWrite = 0x00120116
	)
	access := uint32(fileGenericRead)
	options := uint32(0)
	if directory {
		options |= windowsDirectoryFile
	} else {
		access |= fileGenericWrite
		options |= windowsNonDirectory
	}
	disposition := uint32(windowsFileOpen) // Never silently create an existing lock.
	if create {
		disposition = windowsFileCreate // Exclusive even under a creation race.
	}
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	file, err := windowsOpenLeaf(rootFile, name, access, disposition, options, share, descriptor)
	runtime.KeepAlive(user)
	if err != nil {
		return nil, zero, err
	}
	fail := func(cause error) (*os.File, windowsIdentity, error) {
		file.Close()
		// A created name may now have been replaced. Never delete it here merely
		// because creation/validation failed; an owner-bound recovery stage is
		// still required before this primitive joins public writer preparation.
		return nil, zero, cause
	}
	id, err := windowsHandleIdentity(file, directory)
	if err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	actualRootID, err := windowsHandleIdentity(rootFile, true)
	if err != nil || actualRootID != rootID {
		return fail(errors.Join(err, ErrChanged))
	}
	if err := windowsValidatePrivate(rootFile, user); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return file, id, nil
}

// windowsLockExisting acquires only a private existing single-leaf lock in the
// pinned parent. It never initializes a root or lock, unlinks a lock name, accepts
// environment reentry tokens, or authorizes the caller's external root selection.
func windowsLockExisting(ctx context.Context, parent *os.Root, name string) (func() error, error) {
	// Denying DELETE sharing protects the lock name for the whole wait/hold
	// lifetime. A replacement cannot split this gate into two independent locks.
	file, selected, err := windowsPrivateAtSharing(ctx, parent, name, false, false, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
	if err != nil {
		return nil, err
	}
	for {
		if err := ctx.Err(); err != nil {
			file.Close()
			return nil, err
		}
		locked, err := tryLock(file)
		if err != nil {
			file.Close()
			return nil, err
		}
		if locked {
			live, id, err := windowsPrivateAt(ctx, parent, name, false, false)
			if live != nil {
				live.Close()
			}
			if err != nil || id != selected {
				windowsUnlock(file)
				file.Close()
				return nil, errors.Join(err, ErrChanged)
			}
			var once sync.Once
			var releaseErr error
			return func() error {
				once.Do(func() { releaseErr = errors.Join(windowsUnlock(file), file.Close()) })
				return releaseErr
			}, nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			file.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

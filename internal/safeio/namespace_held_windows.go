package safeio

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// The source was already selected by the common version protocol. ReOpenFile
// grants namespace access to that object, never to a fresh pathname selection.
// Denying DELETE sharing pins the old link while the ID/name fence and native
// operation execute; incompatible shares remain explicit errors.
func platformNamespaceHeld(source, destination *os.Root, oldname, newname string, original *os.File, expectedID string, link bool) error {
	return windowsNamespaceHeldProfile(source, destination, oldname, newname, original, expectedID, "", link)
}

func platformProfiledNamespaceHeld(source, destination *os.Root, oldname, newname string, original *os.File, expectedID, profile string, link bool) error {
	return windowsNamespaceHeldProfile(source, destination, oldname, newname, original, expectedID, profile, link)
}

// NamespaceApplied preserves a completed namespace operation separately from
// a later verification or close error. Error causes still support errors.Is.
type windowsNamespaceAppliedError struct{ cause error }

func (e *windowsNamespaceAppliedError) Error() string {
	return "Windows namespace change completed; later checks failed: " + e.cause.Error()
}
func (e *windowsNamespaceAppliedError) Unwrap() error          { return e.cause }
func (e *windowsNamespaceAppliedError) NamespaceApplied() bool { return e != nil }
func markWindowsNamespaceApplied(err error) error {
	if err == nil {
		return nil
	}
	var applied interface{ NamespaceApplied() bool }
	if errors.As(err, &applied) && applied.NamespaceApplied() {
		return err
	}
	return &windowsNamespaceAppliedError{cause: err}
}

type windowsNamespaceHooks struct {
	beforeDirectoryMove func() error
	afterDirectoryMove  func() error
	beforeRegularClose  func(*os.File) error
}

func windowsNamespaceHeldProfile(source, destination *os.Root, oldname, newname string, original *os.File, expectedID, profile string, link bool) error {
	return windowsNamespaceHeldProfileHooks(source, destination, oldname, newname, original, expectedID, profile, link, nil)
}

func windowsNamespaceHeldProfileHooks(source, destination *os.Root, oldname, newname string, original *os.File, expectedID, profile string, link bool, hooks *windowsNamespaceHooks) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	if profile == "" {
		if err := windowsValidatePrivate(original, user); err != nil {
			return err
		}
	} else if !windowsProfileSealValid(profile) {
		return ErrChanged
	}
	if _, err := windowsLeaf(oldname); err != nil {
		return err
	}
	text, err := windowsLeaf(newname)
	if err != nil {
		return err
	}
	info, err := original.Stat()
	if err != nil || redirected(info) || !info.IsDir() && !info.Mode().IsRegular() || link && !info.Mode().IsRegular() {
		return errors.Join(ErrChanged, err)
	}
	access := uint32(0x00010000) // DELETE for rename.
	class := uintptr(10)
	if link {
		access = 0x00000100 // FILE_WRITE_ATTRIBUTES for link.
		class = 11
	}
	flags := uint32(syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if info.IsDir() {
		if profile != "" {
			return ErrChanged
		}
		actual, err := publicationHandleID(original)
		if err != nil || actual != expectedID {
			return errors.Join(ErrChanged, err)
		}
		if hooks != nil && hooks.beforeDirectoryMove != nil {
			if err := hooks.beforeDirectoryMove(); err != nil {
				return err
			}
		}
		// A fresh DELETE handle is needed for native compatibility, but it
		// must match the retained original ID before the namespace syscall.
		moved, moveErr := windowsStoreNamespace(source, destination, oldname, newname, original, expectedID)
		if moved && hooks != nil && hooks.afterDirectoryMove != nil {
			moveErr = errors.Join(moveErr, hooks.afterDirectoryMove())
		}
		if moved {
			return markWindowsNamespaceApplied(moveErr)
		}
		return moveErr
	}
	// Directory operations return above and own their pins in
	// windowsStoreNamespace. These pins are only for the regular-file path.
	from, fromID, err := windowsPinnedDirectory(source)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, from.Close()) }()
	to, toID, err := windowsPinnedDirectory(destination)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, to.Close()) }()
	reopen, err := windowsProc("kernel32.dll", "ReOpenFile")
	if err != nil {
		return err
	}
	h, _, callErr := reopen.Call(original.Fd(), uintptr(access|windowsReadAttributes|windowsReadControl), syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, uintptr(flags))
	runtime.KeepAlive(original)
	if h == 0 || syscall.Handle(h) == syscall.InvalidHandle {
		return windowsBOOLFailure(callErr)
	}
	file := os.NewFile(h, oldname)
	if file == nil {
		syscall.CloseHandle(syscall.Handle(h))
		return os.ErrInvalid
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	if err := windowsCheckNamespaceHeldName(source, oldname, file, expectedID); err != nil {
		return err
	}
	if profile != "" {
		current, err := windowsReadAccessProfile(file, expectedID)
		if err != nil || current.seal != profile {
			return errors.Join(ErrChanged, err)
		}
	}
	actualFrom, fromErr := windowsHandleIdentity(from, true)
	actualTo, toErr := windowsHandleIdentity(to, true)
	if fromErr != nil || toErr != nil || actualFrom != fromID || actualTo != toID {
		return errors.Join(ErrChanged, fromErr, toErr)
	}
	value := windowsNameInformation{RootDirectory: syscall.Handle(to.Fd()), FileNameLength: uint32((len(text) - 1) * 2)}
	copy(value.FileName[:], text)
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), class)
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	runtime.KeepAlive(file)
	runtime.KeepAlive(original)
	runtime.KeepAlive(value)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if status == 0x103 {
		return errors.New("synchronous original-handle namespace operation unexpectedly pending")
	}
	applied = true
	if hooks != nil && hooks.beforeRegularClose != nil {
		if err := hooks.beforeRegularClose(file); err != nil {
			return err
		}
	}
	return nil
}

// The caller already holds the original namespace handle without DELETE
// sharing. This metadata reader must itself share DELETE, because that held
// handle has DELETE access for rename/disposition. The original guard remains
// open throughout, so sharing on this extra reader cannot permit a foreign
// replacement or deletion.
func windowsCheckNamespaceHeldName(parent *os.Root, name string, original *os.File, expectedID string) (returned error) {
	actual, err := publicationHandleID(original)
	if err != nil || actual != expectedID {
		return errors.Join(ErrChanged, err)
	}
	root, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	named, err := windowsOpenLeaf(root, name, windowsReadAttributes, windowsFileOpen, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, named.Close()) }()
	actual, err = publicationHandleID(named)
	if err != nil || actual != expectedID {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

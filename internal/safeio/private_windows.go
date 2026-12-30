//go:build windows

package safeio

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// Pinned Go1.27.4 syscall registers these two exact lower-case names through
// sysdll.Add and LoadDLL uses the system-library loader for them. Never accept
// an environment/library path here. ntdll is loaded by an absolute system path.
var windowsDLLs = struct {
	sync.Mutex
	values map[string]*syscall.DLL
}{values: map[string]*syscall.DLL{}}

func windowsProc(library, name string) (*syscall.Proc, error) {
	if library != "kernel32.dll" && library != "advapi32.dll" && library != "ntdll.dll" {
		return nil, errors.New("unapproved Windows library")
	}
	loadPath := library
	if library == "ntdll.dll" {
		// Resolve the system directory through the already system-loaded kernel32
		// binding, not SystemRoot/PATH/CWD supplied by the process environment.
		proc, err := windowsProc("kernel32.dll", "GetSystemDirectoryW")
		if err != nil {
			return nil, err
		}
		buffer := make([]uint16, 32768)
		n, _, callErr := proc.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
		if n == 0 {
			return nil, windowsBOOLFailure(callErr)
		}
		if n >= uintptr(len(buffer)) {
			return nil, errors.New("Windows system directory exceeds the bounded buffer")
		}
		loadPath = filepath.Join(syscall.UTF16ToString(buffer[:n]), library)
	}
	windowsDLLs.Lock()
	defer windowsDLLs.Unlock()
	dll := windowsDLLs.values[library]
	if dll == nil {
		var err error
		dll, err = syscall.LoadDLL(loadPath)
		if err != nil {
			return nil, err
		}
		windowsDLLs.values[library] = dll
	}
	// A process-lifetime binding keeps DLL code alive; FreeLibrary before use
	// would invalidate the Proc. These fixed modules are already process imports.
	return dll.FindProc(name)
}

func windowsBOOLFailure(err error) error {
	if err == nil || errors.Is(err, syscall.Errno(0)) {
		return errors.New("Windows API failed without a last-error code")
	}
	return err
}

func windowsCurrentUserSID() (*syscall.SID, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Impersonation would make process TokenUser an inaccurate effective actor.
	// The draft refuses it rather than inventing a parent/child authority model.
	thread, err := windowsProc("kernel32.dll", "GetCurrentThread")
	if err != nil {
		return nil, err
	}
	openThread, err := windowsProc("advapi32.dll", "OpenThreadToken")
	if err != nil {
		return nil, err
	}
	h, _, _ := thread.Call()
	var impersonation syscall.Token
	r, _, callErr := openThread.Call(h, syscall.TOKEN_QUERY, 1, uintptr(unsafe.Pointer(&impersonation)))
	if r != 0 {
		impersonation.Close()
		return nil, errors.New("Windows private operations do not support impersonated threads")
	}
	if !errors.Is(callErr, syscall.Errno(1008)) { // ERROR_NO_TOKEN
		return nil, windowsBOOLFailure(callErr)
	}
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid.Copy()
}

// WindowsCurrentPrincipal returns the same non-impersonated principal used
// by filesystem selection, so registry and filesystem participants agree.
func WindowsCurrentPrincipal() (string, error) {
	sid, err := windowsCurrentUserSID()
	if err != nil {
		return "", err
	}
	return sid.String()
}

func windowsEqualSID(a, b *syscall.SID) (bool, error) {
	if a == nil || b == nil {
		return false, errors.New("missing Windows owner SID")
	}
	proc, err := windowsProc("advapi32.dll", "EqualSid")
	if err != nil {
		return false, err
	}
	r, _, _ := proc.Call(uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)))
	runtime.KeepAlive(a)
	runtime.KeepAlive(b)
	return r != 0, nil
}

type windowsACL struct {
	Revision, Reserved  byte
	Size, Count, Unused uint16
}

type windowsACE struct {
	Kind, Flags byte
	Size        uint16
	Mask        uint32
	SIDStart    uint32
}

// Provisional strict private profile: current TokenUser owns the object, and a
// protected non-null DACL has one explicit owner-only full-control ACE. This is
// deliberately narrower than arbitrary inherited Windows ACLs; no broad
// "0600 means private" inference, foreign ACL adoption or repair is performed.
func windowsValidatePrivate(file *os.File, user *syscall.SID) error {
	if file == nil {
		return os.ErrInvalid
	}
	err := windowsValidatePrivateObject(syscall.Handle(file.Fd()), 1, user, 0x001f01ff)
	runtime.KeepAlive(file)
	return err
}

// File and kernel objects have different native full-control masks. Keep the
// same strict owner/protected/single-ACE policy without treating a file mask as
// evidence of mutex permissions. The caller owns the handle throughout.
func windowsValidatePrivateObject(handle syscall.Handle, kind uint32, user *syscall.SID, fullControl uint32) error {
	_, err := windowsPrivateObjectState(handle, kind, user, fullControl)
	return err
}

// The returned state is derived from one actual native security descriptor,
// after the same strict validation used by locks and private file creation.
func windowsPrivateObjectState(handle syscall.Handle, kind uint32, user *syscall.SID, fullControl uint32) (string, error) {
	if handle == 0 || handle == syscall.InvalidHandle || kind != 1 && kind != 6 {
		return "", os.ErrInvalid
	}
	get, err := windowsProc("advapi32.dll", "GetSecurityInfo")
	if err != nil {
		return "", err
	}
	var descriptor unsafe.Pointer
	var owner *syscall.SID
	var acl *windowsACL
	status, _, _ := get.Call(uintptr(handle), uintptr(kind), 0x1|0x4, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&acl)), 0, uintptr(unsafe.Pointer(&descriptor)))
	if status != 0 { // GetSecurityInfo returns DWORD, not BOOL/GetLastError.
		return "", syscall.Errno(status)
	}
	if descriptor == nil {
		return "", errors.New("Windows security descriptor is missing")
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	equal, err := windowsEqualSID(owner, user)
	if err != nil || !equal {
		return "", errors.Join(err, errors.New("Windows private object owner differs from TokenUser"))
	}
	controlProc, err := windowsProc("advapi32.dll", "GetSecurityDescriptorControl")
	if err != nil {
		return "", err
	}
	var control uint16
	var revision uint32
	r, _, callErr := controlProc.Call(uintptr(descriptor), uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&revision)))
	if r == 0 {
		return "", windowsBOOLFailure(callErr)
	}
	if control&0x1004 != 0x1004 || acl == nil || acl.Count != 1 || acl.Size < uint16(unsafe.Sizeof(windowsACL{})) {
		return "", errors.New("Windows private object needs a protected non-null owner-only DACL")
	}
	getACE, err := windowsProc("advapi32.dll", "GetAce")
	if err != nil {
		return "", err
	}
	var ace *windowsACE
	r, _, callErr = getACE.Call(uintptr(unsafe.Pointer(acl)), 0, uintptr(unsafe.Pointer(&ace)))
	if r == 0 {
		return "", windowsBOOLFailure(callErr)
	}
	// The native descriptor/ACL remains allocated through this bounded parse.
	start := uintptr(unsafe.Pointer(acl))
	position := uintptr(unsafe.Pointer(ace))
	if ace == nil || position < start+unsafe.Sizeof(windowsACL{}) || position+unsafe.Sizeof(windowsACE{}) > start+uintptr(acl.Size) {
		return "", errors.New("Windows DACL ACE lies outside its bounded allocation")
	}
	if ace.Kind != 0 || ace.Flags != 0 || int(ace.Size) != 8+user.Len() || position+uintptr(ace.Size) > start+uintptr(acl.Size) || ace.Mask != fullControl {
		return "", errors.New("Windows private DACL is not one explicit user full-control ACE")
	}
	equal, err = windowsEqualSID((*syscall.SID)(unsafe.Pointer(&ace.SIDStart)), user)
	runtime.KeepAlive(descriptor)
	if err != nil || !equal {
		return "", errors.Join(err, errors.New("Windows private DACL grants a different principal"))
	}
	ownerText, err := owner.String()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("windows-private-v1/%s/%04x/%02x/%08x", ownerText, control, ace.Flags, ace.Mask), nil
}
func windowsDescriptor(sddl string) (unsafe.Pointer, error) {
	proc, err := windowsProc("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW")
	if err != nil {
		return nil, err
	}
	text, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var descriptor unsafe.Pointer
	r, _, callErr := proc.Call(uintptr(unsafe.Pointer(text)), 1, uintptr(unsafe.Pointer(&descriptor)), 0)
	runtime.KeepAlive(text)
	if r == 0 {
		return nil, windowsBOOLFailure(callErr)
	}
	if descriptor == nil {
		return nil, errors.New("Windows descriptor conversion returned no allocation")
	}
	return descriptor, nil
}

func windowsPrivateDescriptor(user *syscall.SID) (unsafe.Pointer, error) {
	text, err := user.String()
	if err != nil || !strings.HasPrefix(text, "S-1-") {
		return nil, errors.Join(err, errors.New("invalid Windows user SID"))
	}
	return windowsDescriptor("O:" + text + "D:P(A;;FA;;;" + text + ")")
}

// PrivateDirectoryDescriptor exposes the exact owner-only protected descriptor
// this package's own publications create, for native machine-layer fixtures
// that must present the same runtime-parent contract. The descriptor is the
// caller's allocation to free with LocalFree.
func PrivateDirectoryDescriptor(user *syscall.SID) (unsafe.Pointer, error) {
	return windowsPrivateDescriptor(user)
}

// CurrentUserSID exposes the caller's Windows SID for the same fixtures.
func CurrentUserSID() (*syscall.SID, error) {
	return windowsCurrentUserSID()
}

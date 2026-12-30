package safeio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// Snapshot ordinary parent owner/DACL state without granting it the stricter
// private-child policy or inspecting audit SACLs. Canonical ACE bytes exclude
// descriptor allocation slack; any actual access-policy change invalidates it.
func windowsSecuritySnapshot(file *os.File) (string, error) {
	get, err := windowsProc("advapi32.dll", "GetSecurityInfo")
	if err != nil {
		return "", err
	}
	var descriptor unsafe.Pointer
	status, _, _ := get.Call(file.Fd(), 1, 0x1|0x4, 0, 0, 0, 0, uintptr(unsafe.Pointer(&descriptor)))
	runtime.KeepAlive(file)
	if status != 0 {
		return "", syscall.Errno(status)
	}
	if descriptor == nil {
		return "", ErrChanged
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	raw, err := windowsRelativeProfileDescriptor(descriptor)
	if err != nil {
		return "", err
	}
	owner, err := windowsProfileSID(raw, 4)
	if err != nil {
		return "", err
	}
	dacl, err := windowsProfileACL(raw, 16)
	if err != nil {
		return "", err
	}
	if len(owner) == 0 || len(dacl) == 0 {
		return "", errors.New("original parent owner/DACL is unavailable")
	}
	var state bytes.Buffer
	_ = binary.Write(&state, binary.LittleEndian, binary.LittleEndian.Uint16(raw[2:4])&^uint16(0x8000))
	state.Write(owner)
	state.Write(dacl)
	return contentDigest(state.Bytes()), nil
}

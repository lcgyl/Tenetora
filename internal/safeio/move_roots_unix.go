//go:build darwin || (linux && (amd64 || arm64))

package safeio

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// Both directory descriptors come from already pinned Root handles. A
// replacement of a public quarantine name cannot redirect either operation.
func renamePinnedNoReplace(source, destination *os.Root, oldname, newname string) error {
	from, err := source.Open(".")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := destination.Open(".")
	if err != nil {
		return err
	}
	defer to.Close()
	old, err := syscall.BytePtrFromString(oldname)
	if err != nil {
		return err
	}
	new, err := syscall.BytePtrFromString(newname)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(renameExclusiveTrap, from.Fd(), uintptr(unsafe.Pointer(old)), to.Fd(), uintptr(unsafe.Pointer(new)), renameExclusiveFlag, 0)
	runtime.KeepAlive(old)
	runtime.KeepAlive(new)
	if errno != 0 {
		return errno
	}
	return nil
}

func linkPinned(source, destination *os.Root, oldname, newname string) error {
	from, err := source.Open(".")
	if err != nil {
		return err
	}
	defer from.Close()
	to, err := destination.Open(".")
	if err != nil {
		return err
	}
	defer to.Close()
	old, err := syscall.BytePtrFromString(oldname)
	if err != nil {
		return err
	}
	new, err := syscall.BytePtrFromString(newname)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(linkAtTrap, from.Fd(), uintptr(unsafe.Pointer(old)), to.Fd(), uintptr(unsafe.Pointer(new)), 0, 0)
	runtime.KeepAlive(old)
	runtime.KeepAlive(new)
	if errno != 0 {
		return errno
	}
	return nil
}

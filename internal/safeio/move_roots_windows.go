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

// The native layout matches the pinned Go Windows FILE_RENAME_INFORMATION and
// FILE_LINK_INFORMATION definitions. Both information classes use a BOOLEAN
// replace flag. Zero never permits replacing an occupied destination.
type windowsNameInformation struct {
	Replace        byte
	RootDirectory  syscall.Handle
	FileNameLength uint32
	FileName       [256]uint16
}

func renamePinnedNoReplace(source, destination *os.Root, oldname, newname string) error {
	return windowsNamespaceAt(source, destination, oldname, newname, false)
}

func linkPinned(source, destination *os.Root, oldname, newname string) error {
	return windowsNamespaceAt(source, destination, oldname, newname, true)
}

// windowsNamespaceAt retains both actual parent handles and selects/open-checks
// the source before issuing one native handle-relative operation. Source DELETE
// sharing is denied while selected, preventing another handle from replacing
// its name between the identity fence and rename/link. Existing incompatible
// shares and unsupported/cross-volume operations remain errors; there is no
// path-based fallback, replace retry, or copy/delete emulation.
func windowsNamespaceAt(source, destination *os.Root, oldname, newname string, link bool) error {
	if _, err := windowsLeaf(oldname); err != nil {
		return err
	}
	text, err := windowsLeaf(newname)
	if err != nil {
		return err
	}
	from, fromID, err := windowsPinnedDirectory(source)
	if err != nil {
		return err
	}
	defer from.Close()
	to, toID, err := windowsPinnedDirectory(destination)
	if err != nil {
		return err
	}
	defer to.Close()
	selected, err := source.Lstat(oldname)
	if err != nil {
		return err
	}
	if redirected(selected) || !selected.Mode().IsRegular() && !selected.IsDir() || link && !selected.Mode().IsRegular() {
		return ErrChanged
	}
	access := uint32(0x00010000) // DELETE for handle-relative rename.
	class := uintptr(10)         // FileRenameInformation (ReplaceIfExists=false).
	if link {
		access = 0x00000100 // FILE_WRITE_ATTRIBUTES for FileLinkInformation.
		class = 11
	}
	file, err := windowsOpenLeaf(from, oldname, access|windowsReadAttributes, windowsFileOpen, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	if err != nil {
		return fmt.Errorf("rename source open: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(selected, opened) {
		return errors.Join(ErrChanged, err)
	}
	if _, err := windowsHandleIdentity(file, selected.IsDir()); err != nil {
		return err
	}
	actualFrom, fromErr := windowsHandleIdentity(from, true)
	actualTo, toErr := windowsHandleIdentity(to, true)
	if fromErr != nil || toErr != nil || actualFrom != fromID || actualTo != toID {
		return errors.Join(ErrChanged, fromErr, toErr)
	}
	info := windowsNameInformation{RootDirectory: syscall.Handle(to.Fd()), FileNameLength: uint32((len(text) - 1) * 2)}
	copy(info.FileName[:], text)
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), class)
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	runtime.KeepAlive(file)
	runtime.KeepAlive(info)
	if int32(uint32(status)) < 0 {
		return fmt.Errorf("rename nt status=0x%08x: %w", status, windowsNTError(status))
	}
	if status == 0x103 {
		return errors.New("synchronous Windows namespace operation unexpectedly remained pending")
	}
	return nil
}

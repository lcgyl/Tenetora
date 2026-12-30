//go:build windows

package safeio

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

func openMetadataObject(parent *os.Root, name string, directory bool, purpose MetadataPurpose) (*os.File, error) {
	root, rootID, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if name == "." {
		// ReOpenFile cannot add metadata rights to a directory handle on
		// supported Windows releases. Open the canonical name directly, then
		// bind the new handle to the retained root by full native ID.
		access := uint32(windowsReadAttributes)
		if purpose == MetadataPrivateOwned || purpose == MetadataOwnedDirectory {
			access |= windowsReadControl
		}
		wide, err := syscall.UTF16PtrFromString(parent.Name())
		if err != nil {
			return nil, err
		}
		handle, err := syscall.CreateFile(wide, access,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
			nil, syscall.OPEN_EXISTING,
			syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return nil, err
		}
		if err := syscall.SetHandleInformation(handle, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
			syscall.CloseHandle(handle)
			return nil, err
		}
		file := os.NewFile(uintptr(handle), ".")
		if file == nil {
			syscall.CloseHandle(handle)
			return nil, os.ErrInvalid
		}
		actual, err := windowsHandleIdentity(file, true)
		if err != nil || actual != rootID {
			return nil, errors.Join(ErrChanged, err, file.Close())
		}
		return file, nil
	}
	access := uint32(windowsReadAttributes)
	if purpose == MetadataPrivateOwned || purpose == MetadataOwnedDirectory {
		access |= windowsReadControl
	}
	options := uint32(windowsNonDirectory)
	if directory {
		options = windowsDirectoryFile
	}
	return windowsOpenLeaf(root, name, access, windowsFileOpen, options, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
}

func metadataAttributes(file *os.File) (uint32, error) {
	var info syscall.ByHandleFileInformation
	err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info)
	runtime.KeepAlive(file)
	return info.FileAttributes, err
}

func metadataPurposeState(file *os.File, info fs.FileInfo, purpose MetadataPurpose) (string, error) {
	if purpose == MetadataObserve {
		return "", nil
	}
	if purpose != MetadataPrivateOwned && purpose != MetadataOwnedDirectory {
		return "", errors.New("unknown selected metadata purpose")
	}
	if purpose == MetadataOwnedDirectory && !info.IsDir() {
		return "", errors.New("owned directory metadata requires a directory")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return "", err
	}
	if purpose == MetadataOwnedDirectory {
		// This is the existing ordinary current-owner/no-untrusted-writer
		// directory policy, also used by legacy retirement. Its entire native
		// profile stays immutable for this selection; it is not private-state
		// or byte-input authority. MetadataPrivateOwned remains owner-only.
		_, profile, err := windowsOrdinaryDirectoryProfile(file, user)
		runtime.KeepAlive(file)
		return "windows-owned-directory-v1/" + profile, err
	}
	state, err := windowsPrivateObjectState(syscall.Handle(file.Fd()), 1, user, 0x001f01ff)
	runtime.KeepAlive(file)
	return state, err
}

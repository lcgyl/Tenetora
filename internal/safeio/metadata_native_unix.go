//go:build darwin || linux

package safeio

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

func openMetadataObject(parent *os.Root, name string, _ bool, _ MetadataPurpose) (*os.File, error) {
	flags := syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	if runtime.GOOS == "linux" {
		flags |= 0x200000 // O_PATH: no byte-read or directory-list right.
	} else {
		flags |= 0x8000 // Darwin O_EVTONLY: event descriptor; read permission may still be required.
	}
	return parent.OpenFile(name, flags, 0)
}

func metadataAttributes(*os.File) (uint32, error) { return 0, nil }

func metadataPurposeState(_ *os.File, info fs.FileInfo, purpose MetadataPurpose) (string, error) {
	if purpose == MetadataObserve {
		return "", nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || info.Mode().Perm()&0022 != 0 {
		return "", errors.New("selected owned metadata owner or permissions are unsafe")
	}
	if purpose == MetadataOwnedDirectory {
		if !info.IsDir() {
			return "", errors.New("owned directory metadata requires a directory")
		}
		return fmt.Sprintf("unix-owned-directory-v1/%d/%d/%o", stat.Uid, stat.Gid, uint32(info.Mode())), nil
	}
	if purpose != MetadataPrivateOwned || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return "", errors.New("selected owned metadata owner or permissions are unsafe")
	}
	return fmt.Sprintf("unix-owned-v1/%d/%d/%o", stat.Uid, stat.Gid, uint32(info.Mode())), nil
}

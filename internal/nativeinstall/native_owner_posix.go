//go:build darwin || linux

package nativeinstall

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func nativeLinkIdentity(info fs.FileInfo) string {
	if !nativeLinkOwner(info) {
		return ""
	}
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%x:%x", stat.Dev, stat.Ino)
}

func nativeLinkOwner(info fs.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

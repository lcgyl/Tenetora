//go:build linux

package governance

import (
	"fmt"
	"io/fs"
	"syscall"
)

func factSignature(info fs.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return ""
	}
	return fmt.Sprintf("linux:%x:%x:%d:%d:%d:%d:%d", uint64(stat.Dev), stat.Ino, info.Size(), info.ModTime().UnixNano(), stat.Ctim.Sec, stat.Ctim.Nsec, info.Mode())
}

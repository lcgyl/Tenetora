//go:build darwin || linux

package maintenance

import (
	"io/fs"
	"syscall"
)

func cacheAllocated(info fs.FileInfo) (int64, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return stat.Blocks * 512, true
}

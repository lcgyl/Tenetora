//go:build !darwin && !linux

package maintenance

import "io/fs"

func cacheAllocated(fs.FileInfo) (int64, bool) { return 0, false }

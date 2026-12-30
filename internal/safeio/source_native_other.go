//go:build !darwin && !linux

package safeio

import (
	"context"
	"io/fs"
	"os"
)

type nativeSourceMarkerCache struct{}

func nativeSourceReadSupported() bool { return false }
func nativeSourceReadAt(context.Context, uintptr, string, int64, *nativeSourceMarkerCache, bool) (fs.FileMode, []byte, bool, error) {
	return 0, nil, false, nil
}

func checkNativeSourceParent(*os.File, string, fs.FileInfo) (bool, error) { return false, nil }

func sourceAncestorEpoch(*os.File, bool) (uint32, bool) { return 0, false }

func (*nativeSourceMarkerCache) verifiedLeafEpoch(context.Context, *os.File) uint32 { return 0 }

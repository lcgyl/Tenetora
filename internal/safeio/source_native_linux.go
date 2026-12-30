package safeio

import (
	"context"
	"os"
)

type nativeSourceMarkerCache struct{}

func (*nativeSourceMarkerCache) clean(context.Context, int) bool { return false }

func sourceAncestorEpoch(*os.File, bool) (uint32, bool) { return 0, false }

func (*nativeSourceMarkerCache) verifiedLeafEpoch(context.Context, *os.File) uint32 { return 0 }

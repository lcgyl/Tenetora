//go:build darwin

package safeio

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// APFS advances the directory write generation when names change. Cache only
// the absence of journal names, for one retained parent and at most one second.
type nativeSourceMarkerCache struct {
	seen       bool
	noMarkers  bool
	generation uint32
	deadline   time.Time
}

func (m *nativeSourceMarkerCache) clean(ctx context.Context, directory int) bool {
	if m.seen {
		if m.noMarkers {
			generation, ok := apfsSourceGeneration(directory)
			m.noMarkers = ok && generation == m.generation && time.Now().Before(m.deadline)
		}
		return m.noMarkers
	}
	m.seen = true
	var fsInfo unix.Statfs_t
	if err := unix.Fstatfs(directory, &fsInfo); err != nil || unix.ByteSliceToString(fsInfo.Fstypename[:]) != "apfs" {
		return false
	}
	m.deadline = time.Now().Add(time.Second)
	generation, ok := apfsSourceGeneration(directory)
	if !ok {
		return false
	}
	fd, err := unix.Openat(directory, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	file := os.NewFile(uintptr(fd), "source journal names")
	defer file.Close()
	for count := 0; count < 120000; {
		if publicationReadContextError(ctx) != nil {
			return false
		}
		names, err := file.Readdirnames(128)
		for _, name := range names {
			// Let the filesystem resolve any possible marker spelling,
			// including case and Unicode normalization aliases.
			for i := range len(name) {
				if name[i] >= 0x80 {
					return false
				}
			}
			if len(name) >= len(fixedPrefix) && strings.EqualFold(name[:len(fixedPrefix)], fixedPrefix) {
				return false
			}
		}
		count += len(names)
		if errors.Is(err, io.EOF) {
			after, ok := apfsSourceGeneration(directory)
			m.noMarkers = ok && after == generation && time.Now().Before(m.deadline)
			m.generation = after
			return m.noMarkers
		}
		if err != nil || len(names) == 0 {
			return false
		}
	}
	return false
}

func apfsSourceGeneration(directory int) (uint32, bool) {
	// Darwin struct attrlist and its packed response from sys/attr.h.
	const (
		returnedAttrs   = 0x80000000 // ATTR_CMN_RETURNED_ATTRS
		generationCount = 0x00080000 // ATTR_CMN_GEN_COUNT
		commonExtended  = 0x20       // FSOPT_ATTR_CMN_EXTENDED
	)
	request := struct {
		count, reserved                       uint16
		common, volume, directory, file, fork uint32
	}{count: 5, common: returnedAttrs | generationCount}
	var result struct{ size, common, volume, directory, file, fork, generation uint32 }
	_, _, errno := unix.Syscall6(unix.SYS_FGETATTRLIST, uintptr(directory), uintptr(unsafe.Pointer(&request)), uintptr(unsafe.Pointer(&result)), unsafe.Sizeof(result), commonExtended, 0)
	valid := errno == 0 && result.size == uint32(unsafe.Sizeof(result)) && result.common == returnedAttrs|generationCount
	return result.generation, valid && result.generation != 0
}

func sourceAncestorEpoch(file *os.File, checkFS bool) (uint32, bool) {
	if file == nil {
		return 0, false
	}
	directory := int(file.Fd())
	if checkFS {
		var info unix.Statfs_t
		if unix.Fstatfs(directory, &info) != nil || unix.ByteSliceToString(info.Fstypename[:]) != "apfs" {
			return 0, false
		}
	}
	return apfsSourceGeneration(directory)
}

// Return the same generation that established publication marker absence.
func (m *nativeSourceMarkerCache) verifiedLeafEpoch(ctx context.Context, file *os.File) uint32 {
	if file != nil && m.clean(ctx, int(file.Fd())) {
		return m.generation
	}
	return 0
}

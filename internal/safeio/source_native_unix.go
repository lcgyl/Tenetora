//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func nativeSourceReadSupported() bool { return true }

func nativeSourceReadAt(ctx context.Context, directory uintptr, name string, limit int64, markers *nativeSourceMarkerCache, cleanBatch bool) (fs.FileMode, []byte, bool, error) {
	dir := int(directory)
	if !cleanBatch && !markers.clean(ctx, dir) {
		marker := fixedMarker(name)
		for _, record := range []string{marker, fixedFinalMarker(name), fixedCleanupMarker(marker)} {
			var entry unix.Stat_t
			if err := unix.Fstatat(dir, record, &entry, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
				continue
			}
			return 0, nil, true, &FixedError{FixedOutcome{Status: "pending", Target: name, RecoveryPath: marker, RecoveryRequired: true}, ErrFixedPending}
		}
	}
	var before unix.Stat_t
	if err := unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, nil, true, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, nil, false, nil
	}
	if before.Size < 0 || before.Size > limit {
		return 0, nil, true, errors.New("source input exceeds read limit")
	}
	file, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, nil, true, errors.Join(ErrChanged, err)
	}
	defer unix.Close(file)
	matches := func(other unix.Stat_t) bool {
		return before.Dev == other.Dev && before.Ino == other.Ino && before.Mode == other.Mode &&
			before.Size == other.Size && before.Mtim == other.Mtim && before.Ctim == other.Ctim
	}
	var actual unix.Stat_t
	if err := unix.Fstat(file, &actual); err != nil || !matches(actual) {
		return 0, nil, true, errors.Join(ErrChanged, err)
	}
	bytes := make([]byte, before.Size+1)
	size := 0
	for size < len(bytes) {
		if err := publicationReadContextError(ctx); err != nil {
			return 0, nil, true, err
		}
		n, err := unix.Read(file, bytes[size:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, nil, true, err
		}
		if n == 0 {
			break
		}
		size += n
	}
	if int64(size) != before.Size {
		return 0, nil, true, errors.Join(ErrChanged, io.ErrUnexpectedEOF)
	}
	if err := unix.Fstatat(dir, name, &actual, unix.AT_SYMLINK_NOFOLLOW); err != nil || !matches(actual) {
		return 0, nil, true, errors.Join(ErrChanged, err)
	}
	mode := fs.FileMode(before.Mode & 0777)
	if before.Mode&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if before.Mode&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if before.Mode&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode, bytes[:size], true, publicationReadContextError(ctx)
}

// Compare the live edge with the initially selected directory. The native
// parent is an extra descriptor for its already pinned os.Root.
func checkNativeSourceParent(parent *os.File, name string, original fs.FileInfo) (bool, error) {
	if parent == nil {
		return false, nil
	}
	before, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return false, nil
	}
	var live unix.Stat_t
	if err := unix.Fstatat(int(parent.Fd()), name, &live, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		live.Mode&unix.S_IFMT != unix.S_IFDIR || live.Dev != before.Dev || live.Ino != before.Ino {
		return true, errors.Join(ErrChanged, err)
	}
	return true, nil
}

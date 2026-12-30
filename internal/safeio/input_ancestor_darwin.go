//go:build darwin

package safeio

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

func checkInputDirectoryEdges(directories []inputDirectoryWitness) (bool, error) {
	for index, selected := range directories {
		parent := unix.AT_FDCWD
		name := selected.path
		if index+1 < len(directories) {
			parent = int(directories[index+1].file.Fd())
			name = selected.name
		}
		// Reopen through the original parent so that this check retains the
		// same no-follow and permission checks as openInputNamedDirectory.
		fd, err := unix.Openat(parent, name, unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_EVTONLY, 0)
		if err != nil {
			return true, errors.Join(ErrChanged, err)
		}
		var current unix.Stat_t
		err = unix.Fstat(fd, &current)
		_ = unix.Close(fd)
		if err != nil {
			return true, errors.Join(ErrChanged, err)
		}
		original, ok := selected.info.Sys().(*syscall.Stat_t)
		if !ok || current.Dev != original.Dev || current.Ino != original.Ino || current.Mode != original.Mode {
			return true, ErrChanged
		}
	}
	return true, nil
}

//go:build darwin || linux

package app

import (
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

type ownedPipe struct {
	original       *os.File
	reader         *os.File
	wasNonblocking bool
	once           sync.Once
	closeError     error
}

func (input *ownedPipe) Read(content []byte) (int, error) { return input.reader.Read(content) }
func (input *ownedPipe) Close() error {
	input.once.Do(func() {
		readClose := input.reader.Close()
		var restore error
		connection, err := input.original.SyscallConn()
		if err == nil {
			err = connection.Control(func(fd uintptr) { restore = syscall.SetNonblock(int(fd), input.wasNonblocking) })
		}
		originalClose := input.original.Close()
		input.closeError = errors.Join(readClose, err, restore, originalClose)
	})
	return input.closeError
}

func prepareInput(original io.ReadCloser) (io.ReadCloser, error) {
	file, ok := original.(*os.File)
	if !ok {
		return original, nil
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().IsRegular() {
		return original, nil
	}
	if info.Mode()&(os.ModeNamedPipe|os.ModeSocket) == 0 {
		return nil, errors.New("Hook input requires an owned pipe, socket or regular file")
	}
	connection, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var setup error
	duplicate := -1
	wasNonblocking := false
	err = connection.Control(func(fd uintptr) {
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
		if errno != 0 {
			setup = errno
			return
		}
		wasNonblocking = flags&syscall.O_NONBLOCK != 0
		copyFD, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_DUPFD_CLOEXEC, 0)
		if errno != 0 {
			setup = errno
			return
		}
		duplicate = int(copyFD)
		setup = syscall.SetNonblock(duplicate, true)
	})
	if err != nil || setup != nil {
		if duplicate >= 0 {
			syscall.Close(duplicate)
		}
		return nil, errors.Join(err, setup)
	}
	reader := os.NewFile(uintptr(duplicate), "tenetora-owned-protocol-input")
	input := &ownedPipe{original: file, reader: reader, wasNonblocking: wasNonblocking}
	// NewFile only attempts poller registration. Validate the result before any
	// read; do not fall back to an uninterruptible inherited descriptor.
	if reader == nil {
		var restore error
		controlErr := connection.Control(func(fd uintptr) { restore = syscall.SetNonblock(int(fd), wasNonblocking) })
		syscall.Close(duplicate)
		return nil, errors.Join(errors.New("native input descriptor is invalid"), controlErr, restore)
	}
	if err := reader.SetReadDeadline(time.Time{}); err != nil {
		input.Close()
		return nil, errors.New("native input cannot be made cancellable")
	}
	return input, nil
}

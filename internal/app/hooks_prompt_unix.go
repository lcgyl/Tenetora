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

// Only this prompt's duplicate is closed to interrupt a pending terminal read.
// Dup shares file status flags, so Close restores the caller's original mode.
type hooksPromptInput struct {
	original, reader *os.File
	wasNonblocking   bool
	once             sync.Once
	closeError       error
}

func (input *hooksPromptInput) Read(raw []byte) (int, error) { return input.reader.Read(raw) }
func (input *hooksPromptInput) Close() error {
	input.once.Do(func() {
		readErr := input.reader.Close()
		var restore error
		connection, err := input.original.SyscallConn()
		if err == nil {
			err = connection.Control(func(fd uintptr) { restore = syscall.SetNonblock(int(fd), input.wasNonblocking) })
		}
		input.closeError = errors.Join(readErr, err, restore)
	})
	return input.closeError
}

func hooksPromptReader(original io.Reader) (io.ReadCloser, error) {
	file, ok := original.(*os.File)
	if !ok {
		return nil, errors.New("interactive Hook prompt requires a terminal file")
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
			_ = syscall.Close(duplicate)
		}
		return nil, errors.Join(err, setup)
	}
	reader := os.NewFile(uintptr(duplicate), "tenetora-owned-prompt-input")
	input := &hooksPromptInput{original: file, reader: reader, wasNonblocking: wasNonblocking}
	if reader == nil {
		var restore error
		controlErr := connection.Control(func(fd uintptr) { restore = syscall.SetNonblock(int(fd), wasNonblocking) })
		_ = syscall.Close(duplicate)
		return nil, errors.Join(errors.New("native prompt descriptor is unavailable"), controlErr, restore)
	}
	if err := reader.SetReadDeadline(time.Time{}); err != nil {
		_ = input.Close()
		return nil, errors.New("native terminal prompt cannot be made cancellable")
	}
	return input, nil
}

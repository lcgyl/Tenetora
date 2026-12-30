//go:build darwin

package app

import (
	"syscall"
	"unsafe"
)

func hooksTerminal(fd uintptr) bool {
	var state syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&state)))
	return errno == 0
}

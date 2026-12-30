//go:build windows

package app

import (
	"syscall"
	"unsafe"
)

var hooksGetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("GetConsoleMode")

func hooksTerminal(fd uintptr) bool {
	var mode uint32
	result, _, _ := hooksGetConsoleMode.Call(fd, uintptr(unsafe.Pointer(&mode)))
	return result != 0
}

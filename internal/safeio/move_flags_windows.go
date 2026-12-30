//go:build windows

package safeio

import (
	"errors"
	"syscall"
	"unsafe"
)

// MoveFileExW flag values. MOVEFILE_REPLACE_EXISTING is deliberately absent:
// every staged-directory publication in this package must keep "destination
// absent" semantics, and the destination absence is fenced by an earlier
// identity-checked Lstat. Writing 0x1 here used to mean REPLACE_EXISTING,
// which silently turned an exclusive rename into an overwrite.
const (
	movefileWriteThrough   = 0x8 // MOVEFILE_WRITE_THROUGH
	movefileNoReplaceFlags = movefileWriteThrough
)

// windowsMoveNoReplace performs one exclusive directory rename over absolute
// paths with MOVEFILE_WRITE_THROUGH only. It never passes
// MOVEFILE_REPLACE_EXISTING, so a destination that exists, appears late or is
// otherwise occupied keeps the source intact and reports the native failure.
func windowsMoveNoReplace(fromText, toText *uint16) error {
	proc, err := windowsProc("kernel32.dll", "MoveFileExW")
	if err != nil {
		return err
	}
	ok, _, callErr := proc.Call(
		uintptr(unsafe.Pointer(fromText)),
		uintptr(unsafe.Pointer(toText)),
		uintptr(movefileNoReplaceFlags),
	)
	if ok == 0 {
		return windowsBOOLFailure(callErr)
	}
	return nil
}

// windowsMoveNoReplaceErrno reports whether the failure means the destination
// already existed, so callers can distinguish "raced target" from other errors.
func windowsMoveNoReplaceErrno(err error) bool {
	return errors.Is(err, syscall.ERROR_ALREADY_EXISTS) || errors.Is(err, syscall.Errno(183))
}

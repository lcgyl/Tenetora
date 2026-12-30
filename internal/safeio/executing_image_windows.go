package safeio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

func windowsMainImage() (uintptr, error) {
	get, err := windowsProc("kernel32.dll", "GetModuleHandleW")
	if err != nil {
		return 0, err
	}
	module, _, callErr := get.Call(0)
	if module == 0 {
		return 0, windowsBOOLFailure(callErr)
	}
	return module, nil
}

// Select the current backing section name at the original main-image base.
// The returned name remains only a locator; the retained file must still pass
// the native image/file comparison before its bytes are consumed.
func windowsMainImageName(module uintptr) (string, error) {
	if module == 0 {
		return "", ErrChanged
	}
	query, err := windowsProc("ntdll.dll", "NtQueryVirtualMemory")
	if err != nil {
		return "", err
	}
	// MemoryMappedFilenameInformation returns a native UNICODE_STRING followed
	// by its UTF-16 storage in the supplied buffer on supported Windows hosts.
	// Reserve the complete bounded Windows name plus the native header once.
	var info struct {
		length  uint16
		maximum uint16
		buffer  *uint16
		text    [32768]uint16
	}
	var returned uintptr
	status, _, _ := query.Call(^uintptr(0), module, 2, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&returned)))
	if uint32(status) != 0 {
		return "", fmt.Errorf("%w: mapped main-image name returned NTSTATUS 0x%08x", ErrChanged, uint32(status))
	}
	header := unsafe.Offsetof(info.text)
	base := uintptr(unsafe.Pointer(&info))
	pointer := uintptr(unsafe.Pointer(info.buffer))
	if returned < header || returned > unsafe.Sizeof(info) || info.length == 0 || info.length%2 != 0 || info.maximum%2 != 0 || info.length > info.maximum || pointer < base || pointer%2 != 0 {
		return "", ErrChanged
	}
	offset := pointer - base
	if offset < header || offset > returned || uintptr(info.maximum) > returned-offset {
		return "", ErrChanged
	}
	units := unsafe.Slice(info.buffer, int(info.length/2))
	for _, unit := range units {
		if unit == 0 {
			return "", ErrChanged
		}
	}
	name := syscall.UTF16ToString(units)
	runtime.KeepAlive(&info)
	if !strings.HasPrefix(name, `\Device\`) || strings.ContainsRune(name, 0) {
		return "", ErrChanged
	}
	return `\\?\GLOBALROOT` + name, nil
}

// The native comparison takes the actual main image address first and a data
// view created from this retained file second. Equal names or equal bytes are
// insufficient. Only exact STATUS_SUCCESS is accepted; missing APIs and every
// other status refuse the candidate. No image/data view is ever executed here.
func windowsCheckMainImageFile(ctx context.Context, module uintptr, file *os.File) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if module == 0 || file == nil {
		return ErrChanged
	}
	compare, err := windowsProc("ntdll.dll", "NtAreMappedFilesTheSame")
	if err != nil {
		return err
	}
	mapping, err := syscall.CreateFileMapping(syscall.Handle(file.Fd()), nil, syscall.PAGE_READONLY, 0, 0, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(mapping)) }()
	view, err := syscall.MapViewOfFile(mapping, syscall.FILE_MAP_READ, 0, 0, 1)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, syscall.UnmapViewOfFile(view)) }()
	status, _, _ := compare.Call(module, view)
	runtime.KeepAlive(file)
	if uint32(status) != 0 {
		return fmt.Errorf("%w: main image file comparison returned NTSTATUS 0x%08x", ErrChanged, uint32(status))
	}
	return ctx.Err()
}

// CheckWindowsExecutingImageDigest hashes only the original disk file backing
// this process's main module. The candidate name is a locator, not authority:
// native image/data comparison precedes its first byte read. The retained read
// handle denies write/delete sharing through the final ID/version/DACL and
// mapped-file checks. Existing source/transaction proofs remain the caller's
// responsibility; this does not authenticate an installation by itself.
// A reservation may supply one alternate digest. Both choices consume the same
// original selection, hash and cleanup; an operational failure never triggers
// a second selection that could hide the first error.
func CheckWindowsExecutingImageDigest(ctx context.Context, want string, alternate ...string) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !windowsStoreDigest.MatchString(want) || len(alternate) > 1 || len(alternate) == 1 && !windowsStoreDigest.MatchString(alternate[0]) {
		return ErrChanged
	}
	module, err := windowsMainImage()
	if err != nil {
		return err
	}
	name, err := windowsMainImageName(module)
	if err != nil {
		return err
	}
	wide, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	handle, err := syscall.CreateFile(wide, syscall.GENERIC_READ|windowsReadControl, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(handle), name)
	if file == nil {
		return errors.Join(os.ErrInvalid, syscall.CloseHandle(handle))
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	before, err := windowsPublicationVersion(file)
	if err != nil || before.size <= 0 || before.size > 128*1024*1024 {
		return errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(file)
	if err != nil {
		return err
	}
	if err := windowsCheckMainImageFile(ctx, module, file); err != nil {
		return err
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, before.size+1))
	got := hex.EncodeToString(hash.Sum(nil))
	if err != nil || count != before.size || got != want && (len(alternate) != 1 || got != alternate[0]) {
		return errors.Join(ErrChanged, err)
	}
	after, err := windowsPublicationVersion(file)
	if err != nil || before != after {
		return errors.Join(ErrChanged, err)
	}
	afterSecurity, err := windowsSecuritySnapshot(file)
	if err != nil || security != afterSecurity {
		return errors.Join(ErrChanged, err)
	}
	return windowsCheckMainImageFile(ctx, module, file)
}

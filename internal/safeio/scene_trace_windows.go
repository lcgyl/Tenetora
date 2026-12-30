//go:build windows

package safeio

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func traceSceneNativeFacts(ctx context.Context, entry *sceneEntry, remaining *int64) map[string]any {
	facts := map[string]any{}
	version, err := traceWindowsObjectVersion(entry.file, entry.directory())
	if err != nil {
		facts["native_error"] = err.Error()
		return facts
	}
	facts["id"], facts["creation"], facts["write"], facts["change"] = version.id, version.creation, version.write, version.change
	facts["attributes"], facts["links"] = version.attributes, version.links
	if !entry.directory() && entry.link == nil {
		size, sha, err := traceOriginalHash(ctx, entry.file, remaining)
		facts["size"], facts["sha256"], facts["hash_error"] = size, sha, fmt.Sprint(err)
	}
	metadata := entry.file
	if !entry.directory() {
		metadata, err = windowsReopenProfileHandle(entry.file, windowsReadControl|windowsReadAttributes)
		if err != nil {
			facts["security_error"] = err.Error()
			return facts
		}
		defer metadata.Close()
		id, idErr := publicationHandleID(metadata)
		if idErr != nil || id != version.id {
			facts["security_error"] = "metadata reopen did not identify the original object"
			return facts
		}
	}
	get, err := windowsProc("advapi32.dll", "GetSecurityInfo")
	if err != nil {
		facts["security_error"] = err.Error()
		return facts
	}
	var allocation unsafe.Pointer
	status, _, _ := get.Call(metadata.Fd(), 1, 1|4, 0, 0, 0, 0, uintptr(unsafe.Pointer(&allocation)))
	runtime.KeepAlive(metadata)
	if status != 0 || allocation == nil {
		facts["security_win32"] = uint32(status)
		return facts
	}
	raw, err := windowsRelativeProfileDescriptor(allocation)
	syscall.LocalFree(syscall.Handle(uintptr(allocation)))
	facts["owner_dacl_self_relative_base64"], facts["security_error"] = raw, fmt.Sprint(err)
	after, afterErr := traceWindowsObjectVersion(entry.file, entry.directory())
	facts["version_stable"], facts["after_error"] = afterErr == nil && after == version, fmt.Sprint(afterErr)
	return facts
}

func traceWindowsObjectVersion(file *os.File, directory bool) (windowsPublicationChangeVersion, error) {
	if !directory {
		return windowsPublicationVersion(file)
	}
	var result windowsPublicationChangeVersion
	id, err := publicationHandleID(file)
	if err != nil {
		return result, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
		return result, err
	}
	var basic struct {
		creation, access, write, change int64
		attributes, padding             uint32
	}
	proc, err := windowsProc("kernel32.dll", "GetFileInformationByHandleEx")
	if err != nil {
		return result, err
	}
	ok, _, callErr := proc.Call(file.Fd(), 0, uintptr(unsafe.Pointer(&basic)), unsafe.Sizeof(basic))
	runtime.KeepAlive(file)
	if ok == 0 {
		return result, windowsBOOLFailure(callErr)
	}
	if basic.attributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 || basic.attributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return result, ErrChanged
	}
	return windowsPublicationChangeVersion{id: id, creation: basic.creation, write: basic.write, change: basic.change,
		size: int64(uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)), attributes: basic.attributes, links: info.NumberOfLinks}, nil
}

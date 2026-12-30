//go:build windows

package installplan

import "syscall"

// OPEN_EXISTING only queries the right to add files/subdirectories; it creates
// no probe file and does not mutate the target directory or ACL.
func directoryWritable(path string) bool {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	handle, err := syscall.CreateFile(name, 0x0002|0x0004, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false
	}
	return syscall.CloseHandle(handle) == nil
}

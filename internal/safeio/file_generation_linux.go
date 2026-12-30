package safeio

import (
	"encoding/binary"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// An open file survives unlink, but a recovered transaction can no longer
// hold its original descriptor. Persist a digest of the Linux file handle
// where the kernel can provide one. Exclude the mount ID, which can change
// after a restart. The handle type and contents identify the file instance.
func retainedFileGeneration(file *os.File) (string, error) {
	connection, err := file.SyscallConn()
	if err != nil {
		return "", err
	}
	var handle unix.FileHandle
	var queryErr error
	if err := connection.Control(func(fd uintptr) {
		handle, _, queryErr = unix.NameToHandleAt(int(fd), "", unix.AT_EMPTY_PATH)
	}); err != nil {
		return "", err
	}
	if errors.Is(queryErr, unix.ENOSYS) || errors.Is(queryErr, unix.EOPNOTSUPP) ||
		errors.Is(queryErr, unix.EINVAL) || errors.Is(queryErr, unix.EPERM) {
		return "", nil
	}
	if queryErr != nil {
		return "", queryErr
	}
	raw := handle.Bytes()
	if len(raw) == 0 {
		return "", nil
	}
	return contentDigest(append(binary.BigEndian.AppendUint32(nil, uint32(handle.Type())), raw...)), nil
}

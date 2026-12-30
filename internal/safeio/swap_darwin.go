//go:build darwin

package safeio

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func supportsFixedExchange(directory *os.File) bool {
	info, err := directory.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	if _, err := metadataPurposeState(directory, info, MetadataPrivateOwned); err != nil {
		return false
	}
	var details unix.Statfs_t
	return unix.Fstatfs(int(directory.Fd()), &details) == nil && unix.ByteSliceToString(details.Fstypename[:]) == "apfs"
}

func swapFixedNames(directory *os.File, public, private string) error {
	fd := int(directory.Fd())
	err := unix.RenameatxNp(fd, public, fd, private, unix.RENAME_SWAP)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOSYS) {
		return fixedExchangeUnsupported
	}
	return err
}

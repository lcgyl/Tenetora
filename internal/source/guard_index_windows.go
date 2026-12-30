//go:build windows

package source

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/lcgyl/tenetora/internal/safeio"
	"golang.org/x/sys/windows"
)

const guardIndexSupported = true

func openGuardIndexFile(ctx context.Context, value *GuardIndexSelection) (*os.File, error) {
	// Git for Windows opens the index by name. Retain the original directory
	// chain without delete sharing before letting Git reopen the leaf.
	var chain []string
	for path := value.gitdir; ; path = filepath.Dir(path) {
		chain = append(chain, path)
		if filepath.Dir(path) == path {
			break
		}
	}
	volume := filepath.VolumeName(value.gitdir)
	if len(volume) != 2 || volume[1] != ':' {
		return nil, errGuardIndex
	}
	root, err := windows.UTF16PtrFromString(chain[len(chain)-1])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return nil, errGuardIndex
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Metadata-only opens do not establish a share reservation.
		parent, err := openGuardIndexWindowsPath(chain[i], windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, true)
		if err != nil {
			return nil, err
		}
		value.pathPins = append(value.pathPins, parent)
	}

	path := filepath.Join(value.gitdir, value.name)
	file, err := openGuardIndexWindowsPath(path, windows.GENERIC_READ|windows.READ_CONTROL, false)
	if err != nil {
		return nil, err
	}
	user, err := safeio.WindowsCurrentPrincipal()
	if err != nil {
		file.Close()
		return nil, err
	}
	handle := windows.Handle(file.Fd())
	identity, err := guardIndexWindowsIdentity(file)
	if err != nil {
		file.Close()
		return nil, err
	}
	type fileStamp struct {
		created, accessed, written, changed int64
		attributes, padding                 uint32
	}
	readStamp := func() (fileStamp, error) {
		defer runtime.KeepAlive(file)
		var stamp fileStamp
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(handle, &info); err != nil || info.NumberOfLinks != 1 {
			return stamp, errGuardIndex
		}
		descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return stamp, err
		}
		owner, _, err := descriptor.Owner()
		if err != nil || owner == nil || owner.String() != user {
			return stamp, errGuardIndex
		}
		if err := windows.GetFileInformationByHandleEx(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&stamp)), uint32(unsafe.Sizeof(stamp))); err != nil {
			return stamp, err
		}
		stamp.accessed = 0
		stamp.padding = 0
		return stamp, nil
	}
	expected, err := readStamp()
	if err != nil {
		file.Close()
		return nil, err
	}
	value.checkNative = func() error {
		if current, err := readStamp(); err != nil || current != expected {
			return errGuardIndex
		}
		named, err := openGuardIndexWindowsPath(path, windows.FILE_READ_ATTRIBUTES, false)
		if err != nil {
			return err
		}
		actual, err := guardIndexWindowsIdentity(named)
		closeErr := named.Close()
		if err != nil || closeErr != nil || actual != identity {
			return errGuardIndex
		}
		return nil
	}
	return file, nil
}

type windowsGuardIndexIdentity struct {
	volume uint64
	file   [16]byte
}

func guardIndexWindowsIdentity(file *os.File) (windowsGuardIndexIdentity, error) {
	var id windowsGuardIndexIdentity
	err := windows.GetFileInformationByHandleEx(windows.Handle(file.Fd()), windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id)))
	runtime.KeepAlive(file)
	if err != nil || id.volume == 0 || id.file == [16]byte{} {
		return windowsGuardIndexIdentity{}, errGuardIndex
	}
	return id, nil
}

func openGuardIndexWindowsPath(path string, access uint32, directory bool) (*os.File, error) {
	wide, err := windows.UTF16PtrFromString("\\\\?\\" + path)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	share := uint32(windows.FILE_SHARE_READ)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		share |= windows.FILE_SHARE_WRITE
	}
	handle, err := windows.CreateFile(wide, access, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	kind, kindErr := windows.GetFileType(handle)
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		kindErr != nil || kind != windows.FILE_TYPE_DISK ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		windows.CloseHandle(handle)
		return nil, errGuardIndex
	}
	return os.NewFile(uintptr(handle), path), nil
}

func guardIndexFileStamp(info fs.FileInfo) (string, error) {
	if info == nil || !info.Mode().IsRegular() || info.Size() < 12 || info.Size() > maxGuardBytes {
		return "", errGuardIndex
	}
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok || data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", errGuardIndex
	}
	return fmt.Sprintf("%d/%d/%d/%d", data.FileAttributes, data.CreationTime.Nanoseconds(), data.LastWriteTime.Nanoseconds(), info.Size()), nil
}

func guardIndexAttach(command *exec.Cmd, value *GuardIndexSelection) error {
	command.Env = append(command.Env, "GIT_INDEX_FILE="+filepath.ToSlash(filepath.Join(value.gitdir, value.name)))
	return nil
}

//go:build darwin || linux

package safeio

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

func publicationHandleID(file *os.File) (string, error) {
	if file == nil {
		return "", os.ErrInvalid
	}
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	return publicationFileID(info)
}

func inputInitialIdentity(before fs.FileInfo, openedID string) error {
	id, err := publicationFileID(before)
	if err != nil || id != openedID {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func publicationFileIDAt(parent *os.Root, name string, expected *os.File) (string, error) {
	expectedID, err := publicationHandleID(expected)
	if err != nil {
		return "", errors.Join(ErrChanged, err)
	}
	file, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	id, err := publicationHandleID(file)
	if err != nil || id != expectedID {
		return "", errors.Join(ErrChanged, err)
	}
	return id, nil
}

func openInputLeaf(parent *os.Root, name string, _ InputPurpose) (*os.File, error) {
	return parent.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}

func validateInputPurpose(_ *os.File, info fs.FileInfo, purpose InputPurpose) error {
	if purpose == InputAuthored {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if purpose != InputPrivateState || !ok || stat.Uid != uint32(os.Getuid()) || info.Mode().Perm() != 0600 {
		return errors.New("selected private input owner or permissions are unsafe")
	}
	return nil
}

func openInputNamedDirectory(path string) (*os.File, error) {
	// Metadata-only ancestor handles do not add a directory-list permission
	// requirement to an existing explicitly selected file read.
	flags := syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	if runtime.GOOS == "linux" {
		flags |= 0x200000 // O_PATH
	} else {
		flags |= 0x8000 // Darwin O_EVTONLY
	}
	return os.OpenFile(path, flags, 0)
}

func openInputDirectory(parent *os.Root, name string) (*os.Root, error) {
	selected, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer selected.Close()
	info, err := selected.Stat()
	if err != nil || !info.IsDir() || redirected(info) {
		return nil, errors.Join(ErrChanged, err)
	}
	directory, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := directory.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		directory.Close()
		return nil, errors.Join(ErrChanged, err)
	}
	return directory, nil
}

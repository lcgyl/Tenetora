//go:build darwin || linux

package safeio

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func redirected(info fs.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }
func nonblockingFlag() int             { return syscall.O_NONBLOCK }

func tryLock(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return false, nil
	}
	return err == nil, err
}

func writesSupported() error { return nil }

func removalDirectoryID(root *os.Root) (string, error) {
	info, err := root.Stat(".")
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("native directory identity unavailable")
	}
	return fmt.Sprintf("unix-%x-%x", uint64(stat.Dev), uint64(stat.Ino)), nil
}

func syncDirectory(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func publicationFileID(info fs.FileInfo) (string, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("native file identity unavailable")
	}
	return fmt.Sprintf("unix-%x-%x", uint64(stat.Dev), uint64(stat.Ino)), nil
}

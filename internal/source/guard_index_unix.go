//go:build darwin || linux

package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

const guardIndexSupported = true

func openGuardIndexFile(_ context.Context, value *GuardIndexSelection) (*os.File, error) {
	return value.directory.OpenFile(value.name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func guardIndexFileStamp(info fs.FileInfo) (string, error) {
	if info == nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 12 || info.Size() > maxGuardBytes || info.Mode().Perm()&0133 != 0 || info.Mode().Perm()&0400 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return "", errGuardIndex
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Uid) != uint64(os.Geteuid()) || stat.Nlink != 1 {
		return "", errGuardIndex
	}
	// Do not include atime: our read-only byte fences can update it. Bind the
	// real inode/owner/mode/size plus mtime and ctime instead.
	return fmt.Sprintf("%d/%d/%d/%d/%d/%d/%d/%s/%s", stat.Dev, stat.Ino, stat.Mode, stat.Nlink, stat.Uid, stat.Gid, info.Size(), info.ModTime().String(), guardIndexChangeTime(stat)), nil
}

func guardIndexAttach(command *exec.Cmd, value *GuardIndexSelection) error {
	if len(command.ExtraFiles) != 0 {
		return errors.New("selected Git index descriptor conflict")
	}
	path := "/dev/fd/3"
	if runtime.GOOS == "linux" {
		path = "/proc/self/fd/3"
	}
	command.ExtraFiles = []*os.File{value.file}
	command.Env = append(command.Env, "GIT_INDEX_FILE="+path)
	return nil
}

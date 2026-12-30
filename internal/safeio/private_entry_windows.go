//go:build windows

package safeio

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// ValidatePrivateEntry re-authenticates one existing governance entry with the
// platform's actual private-object proof. On Windows the displayed 0777/0666
// Lstat bits are only a DACL projection and carry no privacy meaning, so a
// reader must not accept them as evidence: this re-opens the entry through the
// store and requires the exact owner-only protected DACL.
func ValidatePrivateEntry(ctx context.Context, store *Store, path string, directory bool) error {
	if store == nil {
		return os.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := store.privateEntryFile(ctx, path, directory)
	if err != nil {
		return err
	}
	defer file.Close()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return err
	}
	if _, err := windowsHandleIdentity(file, directory); err != nil {
		return errors.Join(ErrChanged, err)
	}
	return ctx.Err()
}

// privateEntryFile opens one governance entry for read only: it never follows
// reparse data and never grants write access.
func (s *Store) privateEntryFile(ctx context.Context, path string, directory bool) (*os.File, error) {
	parent, name, err := s.readParent(path)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if _, err := windowsLeaf(name); err != nil {
		return nil, err
	}
	options := uint32(windowsNonDirectory)
	if directory {
		options = windowsDirectoryFile
	}
	top, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer top.Close()
	return windowsOpenLeaf(top, name, 0x00120089, windowsFileOpen, options,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
}

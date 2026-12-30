//go:build darwin || linux

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"path"
)

// ResumeDirectorySymlink completes only an already persisted proposal after
// an interrupted capture/publication. No unrecognized inode is overwritten.
func (s *Store) ResumeDirectorySymlink(ctx context.Context, after SymlinkProof, before *SymlinkProof) error {
	if s.CheckSymlink(ctx, after) == nil {
		parent, _, err := s.parent(after.Path, false)
		if err != nil {
			return err
		}
		defer parent.Close()
		return syncDirectory(parent)
	}
	if err := s.CheckSymlinkFile(ctx, after, after.Anchor); err != nil {
		return err
	}
	parent, name, err := s.parent(after.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	if _, err := parent.Lstat(name); err == nil {
		if before == nil || s.CheckSymlink(ctx, *before) != nil {
			return ErrChanged
		}
		if err := renamePinnedNoReplace(parent, parent, name, path.Base(after.PreviousTemporary)); err != nil {
			return err
		}
		if err := s.CheckSymlinkFile(ctx, *before, after.PreviousTemporary); err != nil {
			restore := renamePinnedNoReplace(parent, parent, path.Base(after.PreviousTemporary), name)
			return errors.Join(ErrChanged, err, restore)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if before != nil {
		if err := s.CheckSymlinkFile(ctx, *before, after.PreviousTemporary); err != nil {
			return err
		}
	}
	target, err := s.OpenDirectory(after.TargetRoot)
	if err != nil {
		return err
	}
	id, err := DirectoryIdentity(target)
	closeErr := target.Close()
	if err != nil || closeErr != nil || id != after.TargetID {
		return errors.Join(ErrChanged, err, closeErr)
	}
	if err := linkPinned(parent, parent, path.Base(after.Anchor), name); err != nil {
		return err
	}
	if err := s.CheckSymlink(ctx, after); err != nil {
		return err
	}
	return syncDirectory(parent)
}

//go:build windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"runtime"
)

// ResumeDirectorySymlink consumes the exact persisted native link proposal;
// directory junctions and actual directory symlinks retain distinct formats.
// The private regular anchor authenticates the one original reparse object,
// which must still be at its recorded prepared or final location.
func (s *Store) ResumeDirectorySymlink(ctx context.Context, after SymlinkProof, before *SymlinkProof) error {
	kind, err := windowsDirectoryLinkKindFor(after.Format)
	if err != nil || kind.fixedAlias {
		return ErrChanged
	}
	return s.resumeWindowsDirectoryLink(ctx, after, before, nil)
}

func (s *Store) resumeWindowsDirectoryLink(ctx context.Context, after SymlinkProof, before *SymlinkProof, changed *bool) (returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	applied := false
	defer func() {
		if applied {
			if changed != nil {
				*changed = true
			}
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	capture := func(p SymlinkProof, from, to string, backing bool) error {
		err := s.captureWindowsProofLink(ctx, p, from, to, backing)
		var effect interface{ NamespaceApplied() bool }
		applied = applied || err == nil || (errors.As(err, &effect) && effect.NamespaceApplied())
		return err
	}
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.validWindowsSymlinkProof(after); err != nil {
		return err
	}
	if before != nil && (before.Path != after.Path || s.validWindowsSymlinkProof(*before) != nil) {
		return ErrChanged
	}
	// Distinguish an already effective original from an old or unknown entry.
	if err := s.checkWindowsSymlinkUngated(ctx, after, after.Path, true); err == nil {
		if before != nil {
			if err := s.checkWindowsSymlinkUngated(ctx, *before, after.PreviousTemporary, false); err != nil {
				return err
			}
		}
		parent, _, err := s.parent(after.Path, false)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, parent.Close()) }()
		return syncDirectory(parent)
	} else if !errors.Is(err, ErrChanged) && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Authenticate the exact ready object before disturbing an old entry.
	if err := s.checkWindowsSymlinkUngated(ctx, after, after.Temporary, true); err != nil {
		return err
	}
	if _, err := s.EntryMode(ctx, after.Path); err == nil {
		if before == nil {
			return ErrChanged
		}
		if err := s.checkWindowsSymlinkUngated(ctx, *before, before.Path, true); err != nil {
			return err
		}
		if err := capture(*before, before.Path, after.PreviousTemporary, true); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if before != nil {
		if err := s.checkWindowsSymlinkUngated(ctx, *before, after.PreviousTemporary, false); err != nil {
			return err
		}
	}
	if err := capture(after, after.Temporary, after.Path, true); err != nil {
		return err
	}
	return s.checkWindowsSymlinkUngated(ctx, after, after.Path, true)
}

func (s *Store) ResumeWindowsRuntimeAlias(ctx context.Context, alias, current SymlinkProof) (returned error) {
	if alias.Format != windowsRuntimeAliasFormat || !windowsFixedRuntimeAlias(alias.Path, alias.TargetRoot) || alias.TargetID != current.ParentID {
		return ErrChanged
	}
	release, err := s.holdWindowsRuntimeCurrent(ctx, current)
	if err != nil {
		return err
	}
	applied := false
	defer func() {
		returned = errors.Join(returned, release())
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	returned = s.resumeWindowsDirectoryLink(ctx, alias, nil, &applied)
	if returned == nil {
		returned = s.CheckWindowsRuntimeAlias(ctx, alias, current)
	}
	return returned
}

// ResumeWindowsDirectoryJunction reports actual movement separately from a
// successful verification of an already effective original current object.
func (s *Store) ResumeWindowsDirectoryJunction(ctx context.Context, after SymlinkProof, before *SymlinkProof) (changed bool, returned error) {
	if after.Format != windowsJunctionFormat {
		return false, ErrChanged
	}
	returned = s.resumeWindowsDirectoryLink(ctx, after, before, &changed)
	return changed, returned
}

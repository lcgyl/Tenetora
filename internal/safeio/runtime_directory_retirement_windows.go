//go:build windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"runtime"
	"unsafe"
)

type windowsDirectoryRetirementContextKey struct{}

func (s *Store) ValidateWindowsDirectoryRetirement(p WindowsDirectoryRetirement) error {
	if err := s.validWindowsSymlinkProof(p.Proof); err != nil {
		return err
	}
	if _, err := components(p.Path); err != nil {
		return err
	}
	if path.Dir(p.Path) != path.Dir(p.Proof.Path) || path.Dir(p.Captured) != path.Dir(p.Path) ||
		!publicationTemporary.MatchString(path.Base(p.Captured)) || p.Captured == p.Path || p.Captured == p.Proof.Temporary || p.Captured == p.Proof.Anchor {
		return ErrChanged
	}
	return nil
}

func (s *Store) SelectWindowsDirectoryRetirement(ctx context.Context, proof SymlinkProof, relative, captured string) (WindowsDirectoryRetirement, error) {
	p := WindowsDirectoryRetirement{Proof: proof, Path: relative, Captured: captured}
	if err := s.ValidateWindowsDirectoryRetirement(p); err != nil {
		return p, err
	}
	if err := s.CheckSymlinkFile(ctx, proof, relative); err != nil {
		return p, err
	}
	var err error
	p.Parents, err = s.windowsRetirementParents(ctx, relative)
	if err != nil {
		return p, err
	}
	if _, err := s.EntryMode(ctx, captured); !errors.Is(err, fs.ErrNotExist) {
		return p, errors.Join(ErrChanged, err)
	}
	return p, nil
}

func (s *Store) CaptureWindowsDirectoryRetirement(ctx context.Context, p WindowsDirectoryRetirement) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.ValidateWindowsDirectoryRetirement(p); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	metadata, err := s.SelectMetadata(ctx, path.Dir(p.Path), MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	if _, err := s.EntryMode(ctx, p.Captured); err == nil {
		if err := s.checkWindowsSymlinkUngated(ctx, p.Proof, p.Captured, false); err != nil {
			return err
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := s.captureWindowsProofLink(context.WithValue(ctx, windowsDirectoryRetirementContextKey{}, p), p.Proof, p.Path, p.Captured, false); err != nil {
			return err
		}
		applied = true
	} else {
		return err
	}
	if _, err := s.EntryMode(ctx, p.Path); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	if err := s.checkWindowsSymlinkUngated(ctx, p.Proof, p.Captured, false); err != nil {
		return err
	}
	if err := metadata.CheckDirectory(ctx, s, path.Dir(p.Path)); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	parent, _, err := s.parent(p.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	if err := s.windowsLinkStep(ctx, "before-retirement-capture-barrier", parent, path.Base(p.Path)); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if _, err := s.EntryMode(ctx, p.Path); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	return errors.Join(s.checkWindowsSymlinkUngated(ctx, p.Proof, p.Captured, false), s.checkWindowsRetirementParents(ctx, p.Path, p.Parents))
}

// Disposition uses the verified no-follow object handle and never follows or
// enumerates the directory target. The journal must record capture first.
func (s *Store) DiscardWindowsDirectoryRetirement(ctx context.Context, p WindowsDirectoryRetirement) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.ValidateWindowsDirectoryRetirement(p); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	metadata, err := s.SelectMetadata(ctx, path.Dir(p.Path), MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	if _, err := s.EntryMode(ctx, p.Path); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	parent, selected, err := s.selectWindowsProofLink(ctx, p.Proof, p.Captured, true, false)
	if errors.Is(err, fs.ErrNotExist) {
		// A previous call may have disposed the captured original before the
		// journal update. Its original proof/parent must still authenticate.
		if err := s.readWindowsLinkAnchor(ctx, p.Proof); err != nil {
			return err
		}
		if _, err := s.EntryMode(ctx, p.Captured); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
		if _, err := s.EntryMode(ctx, p.Path); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
		parent, _, err := s.parent(p.Path, false)
		if err != nil {
			return err
		}
		id, idErr := DirectoryIdentity(parent)
		if idErr != nil || id != p.Proof.ParentID {
			return errors.Join(ErrChanged, idErr, parent.Close())
		}
		defer func() { returned = errors.Join(returned, parent.Close()) }()
		return s.finishWindowsDirectoryRetirement(ctx, p, parent)
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	_, leaf := splitRelative(p.Captured)
	if err := s.windowsLinkStep(ctx, "before-retirement-disposition", parent, leaf); err != nil {
		return err
	}
	if err := metadata.CheckDirectory(ctx, s, path.Dir(p.Path)); err != nil {
		return err
	}
	if err := s.readWindowsLinkAnchor(ctx, p.Proof); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	actual, profile, err := windowsOwnDirectoryLinkProfile(selected.file, selected.identity, selected.kind)
	if err != nil || selected.identity.String() != p.Proof.FileID || actual != p.Proof.Target || profile != p.Proof.NativeProfile {
		return errors.Join(ErrChanged, err)
	}
	if err := s.checkWindowsSymlinkUngated(ctx, p.Proof, p.Captured, false); err != nil {
		return err
	}
	if _, err := s.EntryMode(ctx, p.Path); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	flags := uint32(1 | 2) // DELETE | POSIX_SEMANTICS: this exact directory entry.
	var ios windowsIOStatus
	status, _, _ := proc.Call(selected.file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 64)
	runtime.KeepAlive(selected.file)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if status != 0 || ios.Status != 0 {
		return ErrChanged
	}
	applied = true
	if err := selected.Close(); err != nil {
		return err
	}
	selected.file = nil
	if err := s.windowsLinkStep(ctx, "after-retirement-disposition", parent, leaf); err != nil {
		return err
	}
	if _, err := s.EntryMode(ctx, p.Captured); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	if _, err := s.EntryMode(ctx, p.Path); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	return errors.Join(metadata.CheckDirectory(ctx, s, path.Dir(p.Path)), s.finishWindowsDirectoryRetirement(ctx, p, parent))
}

func (s *Store) finishWindowsDirectoryRetirement(ctx context.Context, p WindowsDirectoryRetirement, parent *os.Root) error {
	if err := s.windowsLinkStep(ctx, "before-retirement-dispose-barrier", parent, path.Base(p.Path)); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	for _, name := range []string{p.Path, p.Captured} {
		if _, err := s.EntryMode(ctx, name); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
	}
	return errors.Join(s.readWindowsLinkAnchor(ctx, p.Proof), s.checkWindowsRetirementParents(ctx, p.Path, p.Parents))
}

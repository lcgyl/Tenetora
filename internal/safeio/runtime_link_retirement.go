package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// RuntimeLinkRetirement identifies an owned POSIX runtime link at one
// journaled sibling location. Its target is compared as bytes.
type RuntimeLinkRetirement struct {
	Root, Path, Target, NativeID, ParentID, Captured string
}

func (s *Store) SelectRuntimeLinkRetirement(ctx context.Context, relative, target, slot string, expected fs.FileInfo) (RuntimeLinkRetirement, error) {
	if err := ctx.Err(); err != nil {
		return RuntimeLinkRetirement{}, err
	}
	if expected == nil || !publicationTemporary.MatchString(slot) {
		return RuntimeLinkRetirement{}, ErrChanged
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return RuntimeLinkRetirement{}, err
	}
	defer parent.Close()
	selected, err := parent.Lstat(name)
	if err != nil || selected.Mode()&os.ModeSymlink == 0 || !os.SameFile(selected, expected) {
		return RuntimeLinkRetirement{}, errors.Join(ErrChanged, err)
	}
	value, err := parent.Readlink(name)
	if err != nil || value != target {
		return RuntimeLinkRetirement{}, errors.Join(ErrChanged, err)
	}
	id, idErr := publicationFileID(selected)
	parentID, parentErr := DirectoryIdentity(parent)
	if err := errors.Join(idErr, parentErr); err != nil {
		return RuntimeLinkRetirement{}, err
	}
	base, _ := splitRelative(relative)
	return RuntimeLinkRetirement{s.Fingerprint(), relative, target, id, parentID, relativeJoin(base, slot)}, nil
}

func (s *Store) checkRuntimeLinkRetirement(proof RuntimeLinkRetirement, parent *os.Root, leaf string) error {
	if proof.Root != s.Fingerprint() || !nativeProofID(proof.NativeID) || !nativeProofID(proof.ParentID) {
		return ErrChanged
	}
	parentID, err := DirectoryIdentity(parent)
	if err != nil || parentID != proof.ParentID {
		return errors.Join(ErrChanged, err)
	}
	info, err := parent.Lstat(leaf)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return ErrChanged
	}
	id, err := publicationFileID(info)
	if err != nil || id != proof.NativeID {
		return errors.Join(ErrChanged, err)
	}
	target, err := parent.Readlink(leaf)
	if err != nil || target != proof.Target {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

// CaptureRuntimeLinkRetirement preserves a possibly raced object at the
// recorded slot. The owner may discard only a matching selected link.
func (s *Store) CaptureRuntimeLinkRetirement(ctx context.Context, proof RuntimeLinkRetirement) error {
	return s.applyRuntimeLinkRetirement(ctx, proof, false)
}

// DiscardRuntimeLinkRetirement requires a durable prior capture decision.
func (s *Store) DiscardRuntimeLinkRetirement(ctx context.Context, proof RuntimeLinkRetirement) error {
	return s.applyRuntimeLinkRetirement(ctx, proof, true)
}

func (s *Store) applyRuntimeLinkRetirement(ctx context.Context, proof RuntimeLinkRetirement, discard bool) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	capturedParent, slot := splitRelative(proof.Captured)
	sourceParent, _ := splitRelative(proof.Path)
	if capturedParent != sourceParent || !publicationTemporary.MatchString(slot) {
		return ErrChanged
	}
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := privateDirectoryProfile(parent); err != nil {
		return err
	}
	state := s.checkRuntimeLinkRetirement(proof, parent, slot)
	if !discard && errors.Is(state, fs.ErrNotExist) {
		if err := s.checkRuntimeLinkRetirement(proof, parent, name); err != nil {
			return err
		}
		if err := renamePinnedNoReplace(parent, parent, name, slot); err != nil {
			return err
		}
		state = s.checkRuntimeLinkRetirement(proof, parent, slot)
	}
	if state != nil && !(discard && errors.Is(state, fs.ErrNotExist)) {
		return state
	}
	if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	if discard && state == nil {
		if err := parent.Remove(slot); err != nil {
			return err
		}
	}
	return syncDirectory(parent)
}

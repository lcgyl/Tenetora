package safeio

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
)

// CaptureJournaledPublication moves an already anchored file to its recorded
// temporary name inside the same private directory. The owner must persist
// the proof before calling and confirm capture before disposing either alias.
func (s *Store) CaptureJournaledPublication(ctx context.Context, proof PublicationProof, limit int64) (returned error) {
	return s.captureJournaledPublication(ctx, proof, limit, nil)
}

// CaptureAuthoredJournaledPublication uses the original retained directory
// profile for Git Hook retirement. The parent must be owned and unredirected.
func (s *Store) CaptureAuthoredJournaledPublication(ctx context.Context, proof PublicationProof, limit int64, owner *MetadataVersion) error {
	if owner == nil {
		return ErrChanged
	}
	return s.captureJournaledPublication(ctx, proof, limit, owner)
}

func (s *Store) captureJournaledPublication(ctx context.Context, proof PublicationProof, limit int64, owner *MetadataVersion) (returned error) {
	if err := validatePublication(proof, s); err != nil {
		return err
	}
	if limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid capture bound")
	}
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != proof.ParentID {
		return errors.Join(ErrChanged, err)
	}
	if owner != nil {
		base, _ := splitRelative(proof.Path)
		if base == "" {
			base = "."
		}
		facts, err := owner.Facts()
		if err != nil || !facts.OwnerVerified || facts.NativeID != parentID || owner.state.purpose != MetadataOwnedDirectory {
			return errors.Join(ErrChanged, err)
		}
		if err := owner.CheckDirectory(ctx, s, base); err != nil {
			return err
		}
	} else if err := privateDirectoryProfile(parent); err != nil {
		return err
	}
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	_, anchor := splitRelative(proof.Anchor)
	_, captured := splitRelative(proof.Temporary)
	_, original, err := selectExpectedFileVersion(ctx, parent, anchor, limit, publicationVersion(proof))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, original.retainedInput.Close()) }()
	if original.version != publicationVersion(proof) {
		return ErrChanged
	}
	_, exists := parent.Lstat(captured)
	if errors.Is(exists, fs.ErrNotExist) {
		// Select the public link using the recorded version. On Windows,
		// reopening the anchor's handle for rename moves the anchor itself.
		_, public, err := selectExpectedFileVersion(ctx, parent, name, limit, original.version)
		if err != nil {
			return fmt.Errorf("select public link for capture: %w", err)
		}
		defer func() { returned = errors.Join(returned, public.retainedInput.Close()) }()
		if public.version != original.version {
			return ErrChanged
		}
		if err := namespaceFileVersion(ctx, parent, parent, name, captured, public, false); err != nil {
			return fmt.Errorf("capture selected file: %w", err)
		}
	} else if exists != nil {
		return exists
	}
	if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	if err := original.check(ctx, parent, captured, limit); err != nil {
		return fmt.Errorf("verify captured file: %w", err)
	}
	return syncDirectory(parent)
}

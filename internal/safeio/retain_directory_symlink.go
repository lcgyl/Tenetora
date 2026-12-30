//go:build darwin || linux

package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path"
	"path/filepath"
)

// RetainDirectorySymlink mints a destination-Store proof from the actual same
// caller-authenticated original link. It never changes the public link or
// copies/modifies original proof identity fields. The caller authenticates the
// old domain receipt and owns the real locks before invoking this primitive.
// Only a private hard-link anchor is created. On any later error it is retained
// with the returned proof; unrecognized objects are never removed.
func (s *Store) RetainDirectorySymlink(ctx context.Context, source *Store, original SymlinkProof, relative, targetRoot string, authorize func(SymlinkProof) error) (result SymlinkProof, returned error) {
	if err := mutationContext(ctx); err != nil {
		return result, err
	}
	if source == nil || authorize == nil {
		return result, ErrChanged
	}
	if _, err := components(relative); err != nil {
		return result, err
	}
	if _, err := components(targetRoot); err != nil {
		return result, err
	}
	if err := source.CheckSymlink(ctx, original); err != nil {
		return result, err
	}
	if filepath.Join(source.Path(), filepath.FromSlash(original.Path)) != filepath.Join(s.Path(), filepath.FromSlash(relative)) || filepath.Join(source.Path(), filepath.FromSlash(original.TargetRoot)) != filepath.Join(s.Path(), filepath.FromSlash(targetRoot)) {
		return result, ErrChanged
	}
	oldRoot, err := source.SelectMetadata(ctx, ".", MetadataObserve)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, oldRoot.Close()) }()
	newRoot, err := s.SelectMetadata(ctx, ".", MetadataObserve)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, newRoot.Close()) }()
	parentMeta, err := s.SelectMetadata(ctx, path.Dir(relative), MetadataOwnedDirectory)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parentMeta.Close()) }()
	backingMeta, err := s.SelectMetadata(ctx, targetRoot, MetadataOwnedDirectory)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, backingMeta.Close()) }()
	parentFacts, err := parentMeta.Facts()
	if err != nil || parentFacts.Kind != "directory" || !parentFacts.OwnerVerified || parentFacts.NativeID != original.ParentID {
		return result, ErrChanged
	}
	targetFacts, err := backingMeta.Facts()
	if err != nil || targetFacts.Kind != "directory" || !targetFacts.OwnerVerified || targetFacts.NativeID != original.TargetID {
		return result, ErrChanged
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != parentFacts.NativeID {
		return result, ErrChanged
	}
	info, err := parent.Lstat(name)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return result, errors.Join(ErrChanged, err)
	}
	fileID, err := publicationFileID(info)
	if err != nil || fileID != original.FileID {
		return result, ErrChanged
	}
	text, err := parent.Readlink(name)
	if err != nil || text != original.Target {
		return result, ErrChanged
	}
	guard := func() error {
		if err := oldRoot.CheckDirectory(ctx, source, "."); err != nil {
			return err
		}
		if err := newRoot.CheckDirectory(ctx, s, "."); err != nil {
			return err
		}
		if err := parentMeta.CheckDirectory(ctx, s, path.Dir(relative)); err != nil {
			return err
		}
		if err := backingMeta.CheckDirectory(ctx, s, targetRoot); err != nil {
			return err
		}
		return source.CheckSymlink(ctx, original)
	}
	if err := guard(); err != nil {
		return result, err
	}
	if err := s.directoryLinkStep(ctx, "before-retain", parent, name); err != nil {
		return result, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, err
	}
	suffix := hex.EncodeToString(nonce[:])
	anchor := ".tenetora-init-pub-" + suffix
	temporary := ".tenetora-write-" + suffix
	if err := linkPinned(parent, parent, name, anchor); err != nil {
		return result, err
	}
	anchored, err := parent.Lstat(anchor)
	if err != nil || anchored.Mode()&os.ModeSymlink == 0 {
		return result, errors.Join(ErrChanged, err)
	}
	actualID, err := publicationFileID(anchored)
	if err != nil || actualID != fileID {
		return result, ErrChanged
	}
	actualText, err := parent.Readlink(anchor)
	if err != nil || actualText != text {
		return result, ErrChanged
	}
	result = SymlinkProof{Format: "tenetora-go-owned-directory-symlink-v1", Root: s.Fingerprint(), Path: relative, Anchor: relativeJoin(path.Dir(relative), anchor), Temporary: relativeJoin(path.Dir(relative), temporary), PreviousTemporary: relativeJoin(path.Dir(relative), temporary+"-before"), ParentID: parentID, FileID: actualID, Target: actualText, TargetRoot: targetRoot, TargetID: targetFacts.NativeID, SHA: contentDigest([]byte(actualText))}
	if err := syncDirectory(parent); err != nil {
		return result, err
	}
	if err := s.CheckSymlink(ctx, result); err != nil {
		return result, err
	}
	if err := guard(); err != nil {
		return result, err
	}
	if err := authorize(result); err != nil {
		return result, err
	}
	if err := s.directoryLinkStep(ctx, "after-retain", parent, name); err != nil {
		return result, err
	}
	if err := guard(); err != nil {
		return result, err
	}
	return result, s.CheckSymlink(ctx, result)
}

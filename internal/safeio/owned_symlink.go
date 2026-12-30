//go:build darwin || linux

package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func (s *Store) directoryLinkStep(ctx context.Context, phase string, parent *os.Root, name string) error {
	if s.fixedTransition != nil {
		if err := s.fixedTransition("directory-symlink-"+phase, parent, name); err != nil {
			return err
		}
	}
	return mutationContext(ctx)
}

func (s *Store) validSymlinkProof(p SymlinkProof) error {
	if runtime.GOOS == "windows" {
		return ErrSymlinkUnsupported
	}
	if p.AnchorFileID != "" || p.NativeProfile != "" {
		return ErrChanged
	}
	if p.Format != "tenetora-go-owned-directory-symlink-v1" || p.Root != s.Fingerprint() || !nativeProofID(p.ParentID) || !nativeProofID(p.FileID) || !nativeProofID(p.TargetID) || p.Target == "" || strings.ContainsAny(p.Target, "\\:\x00\r\n") || filepath.IsAbs(p.Target) || p.SHA != contentDigest([]byte(p.Target)) {
		return ErrChanged
	}
	if _, err := components(p.Path); err != nil {
		return err
	}
	if _, err := components(p.TargetRoot); err != nil {
		return err
	}
	if path.Dir(p.Path) != path.Dir(p.Anchor) || path.Dir(p.Path) != path.Dir(p.Temporary) || path.Dir(p.Path) != path.Dir(p.PreviousTemporary) || !publicationAnchor.MatchString(path.Base(p.Anchor)) || !publicationTemporary.MatchString(path.Base(p.Temporary)) || p.PreviousTemporary != p.Temporary+"-before" {
		return ErrChanged
	}
	resolved := path.Clean(path.Join(path.Dir(p.Path), p.Target))
	if resolved != p.TargetRoot {
		return ErrChanged
	}
	return nil
}
func (s *Store) checkSymlinkAt(ctx context.Context, p SymlinkProof, relative string, backing bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.validSymlinkProof(p); err != nil {
		return err
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != p.ParentID {
		return ErrChanged
	}
	info, err := parent.Lstat(name)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return errors.Join(ErrChanged, err)
	}
	id, err := publicationFileID(info)
	if err != nil || id != p.FileID {
		return ErrChanged
	}
	target, err := parent.Readlink(name)
	if err != nil || target != p.Target {
		return ErrChanged
	}
	anchorParent, anchorName, err := s.parent(p.Anchor, false)
	if err != nil {
		return err
	}
	defer anchorParent.Close()
	anchored, err := anchorParent.Lstat(anchorName)
	if err != nil || anchored.Mode()&os.ModeSymlink == 0 || !os.SameFile(info, anchored) {
		return ErrChanged
	}
	if backing {
		targetMeta, err := s.SelectMetadata(ctx, p.TargetRoot, MetadataOwnedDirectory)
		if err != nil {
			return err
		}
		defer targetMeta.Close()
		targetFacts, err := targetMeta.Facts()
		if err != nil || targetFacts.NativeID != p.TargetID || !targetFacts.OwnerVerified {
			return ErrChanged
		}
		if err := targetMeta.CheckDirectory(ctx, s, p.TargetRoot); err != nil {
			return err
		}
		target, err := s.OpenDirectory(p.TargetRoot)
		if err != nil {
			return err
		}
		targetID, err := DirectoryIdentity(target)
		_ = target.Close()
		if err != nil || targetID != p.TargetID {
			return ErrChanged
		}
	}
	current, err := parent.Lstat(name)
	if err != nil || !os.SameFile(info, current) {
		return ErrChanged
	}
	return ctx.Err()
}
func (s *Store) CheckSymlink(ctx context.Context, p SymlinkProof) error {
	return s.checkSymlinkAt(ctx, p, p.Path, true)
}
func (s *Store) CheckSymlinkFile(ctx context.Context, p SymlinkProof, relative string) error {
	return s.checkSymlinkAt(ctx, p, relative, false)
}

func (s *Store) PublishDirectorySymlink(ctx context.Context, relative, targetRoot, expectedParentID, expectedTargetID string, previous *SymlinkProof, authorize func(SymlinkProof) error) (result SymlinkProof, returned error) {
	if runtime.GOOS == "windows" {
		return result, ErrSymlinkUnsupported
	}
	if err := mutationContext(ctx); err != nil {
		return result, err
	}
	if authorize == nil {
		return result, ErrChanged
	}
	if !nativeProofID(expectedParentID) || !nativeProofID(expectedTargetID) {
		return result, ErrChanged
	}
	if _, err := components(targetRoot); err != nil {
		return result, err
	}
	parentMeta, err := s.SelectMetadata(ctx, path.Dir(relative), MetadataOwnedDirectory)
	if err != nil {
		return result, err
	}
	defer parentMeta.Close()
	parentFacts, err := parentMeta.Facts()
	if err != nil || parentFacts.NativeID != expectedParentID || !parentFacts.OwnerVerified {
		return result, ErrChanged
	}
	backingMeta, err := s.SelectMetadata(ctx, targetRoot, MetadataOwnedDirectory)
	if err != nil {
		return result, err
	}
	defer backingMeta.Close()
	backingFacts, err := backingMeta.Facts()
	if err != nil || backingFacts.NativeID != expectedTargetID || !backingFacts.OwnerVerified {
		return result, ErrChanged
	}
	backing, err := s.OpenDirectory(targetRoot)
	if err != nil {
		return result, err
	}
	defer backing.Close()
	targetID, err := DirectoryIdentity(backing)
	if err != nil || targetID != expectedTargetID {
		return result, errors.Join(ErrChanged, err)
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != expectedParentID {
		return result, errors.Join(ErrChanged, err)
	}
	text, err := filepath.Rel(filepath.FromSlash(path.Dir(relative)), filepath.FromSlash(targetRoot))
	if err != nil {
		return result, err
	}
	text = filepath.ToSlash(text)
	if previous != nil {
		if previous.Path != relative || s.CheckSymlink(ctx, *previous) != nil {
			return result, ErrChanged
		}
	} else if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return result, ErrChanged
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, err
	}
	suffix := hex.EncodeToString(nonce[:])
	temp := ".tenetora-write-" + suffix
	anchor := ".tenetora-init-pub-" + suffix
	if err := parent.Symlink(text, temp); err != nil {
		return result, err
	}
	info, err := parent.Lstat(temp)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return result, ErrChanged
	}
	id, err := publicationFileID(info)
	if err != nil {
		return result, err
	}
	if err := linkPinned(parent, parent, temp, anchor); err != nil {
		return result, err
	}
	result = SymlinkProof{Format: "tenetora-go-owned-directory-symlink-v1", Root: s.Fingerprint(), Path: relative, Anchor: path.Join(path.Dir(relative), anchor), Temporary: path.Join(path.Dir(relative), temp), PreviousTemporary: path.Join(path.Dir(relative), temp+"-before"), ParentID: parentID, FileID: id, Target: text, TargetRoot: targetRoot, TargetID: targetID, SHA: contentDigest([]byte(text))}
	if err := syncDirectory(parent); err != nil {
		return result, err
	}
	if err := s.CheckSymlinkFile(ctx, result, result.Temporary); err != nil {
		return result, err
	}
	if err := authorize(result); err != nil {
		return result, err
	}
	if previous != nil {
		if err := s.CheckSymlink(ctx, *previous); err != nil {
			return result, err
		}
		if err := s.directoryLinkStep(ctx, "before-old-capture", parent, name); err != nil {
			return result, err
		}
		if err := renamePinnedNoReplace(parent, parent, name, temp+"-before"); err != nil {
			return result, err
		}
		if err := s.directoryLinkStep(ctx, "after-old-capture", parent, name); err != nil {
			return result, err
		}
		if err := s.CheckSymlinkFile(ctx, *previous, result.PreviousTemporary); err != nil {
			// A non-cooperating editor may have won the public-name race. Put the
			// captured object back only into an absent name; preserve both versions
			// when another editor already published there. Never restore our old
			// anchor over an unrecognized capture.
			restoreErr := s.restoreUnknownSymlinkCapture(ctx, result.PreviousTemporary, result.Path)
			return result, errors.Join(ErrChanged, err, restoreErr)
		}
	}
	if err := s.CheckSymlinkFile(ctx, result, result.Temporary); err != nil {
		return result, err
	}
	live, _, err := s.parent(relative, false)
	if err != nil {
		return result, err
	}
	same := sameDirectoryRoots(parent, live)
	_ = live.Close()
	if same != nil {
		return result, ErrChanged
	}
	currentTarget, err := s.OpenDirectory(targetRoot)
	if err != nil {
		return result, err
	}
	currentID, err := DirectoryIdentity(currentTarget)
	_ = currentTarget.Close()
	if err != nil || currentID != targetID {
		return result, ErrChanged
	}
	if err := parentMeta.CheckDirectory(ctx, s, path.Dir(relative)); err != nil {
		return result, err
	}
	if err := backingMeta.CheckDirectory(ctx, s, targetRoot); err != nil {
		return result, err
	}
	if err := s.directoryLinkStep(ctx, "before-publication", parent, name); err != nil {
		return result, err
	}
	if err := renamePinnedNoReplace(parent, parent, temp, name); err != nil {
		return result, err
	}
	if err := s.directoryLinkStep(ctx, "after-publication", parent, name); err != nil {
		return result, err
	}
	if err := s.CheckSymlink(ctx, result); err != nil {
		return result, err
	}
	return result, syncDirectory(parent)
}

// Compensation retains the captured link instead of unlinking a public
// name after a check. Exact private names remain in the domain's proof; later
// maintenance can collect them under that same ownership boundary. No foreign
// inode is discarded, even if it wins the last namespace race.
func (s *Store) removeSymlinkName(ctx context.Context, p SymlinkProof, relative string) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.CheckSymlinkFile(ctx, p, relative); err != nil {
		return err
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	captured := p.Temporary + "-removed"
	_, captureName := splitRelative(captured)
	if _, err := parent.Lstat(captureName); err == nil {
		return ErrChanged
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := s.CheckSymlinkFile(ctx, p, relative); err != nil {
		return err
	}
	if err := s.directoryLinkStep(ctx, "before-rollback-capture", parent, name); err != nil {
		return err
	}
	if err := renamePinnedNoReplace(parent, parent, name, captureName); err != nil {
		return err
	}
	if err := s.directoryLinkStep(ctx, "after-rollback-capture", parent, name); err != nil {
		return err
	}
	if err := s.CheckSymlinkFile(ctx, p, captured); err != nil {
		return errors.Join(ErrChanged, err, s.restoreUnknownSymlinkCapture(ctx, captured, relative))
	}
	return syncDirectory(parent)
}
func (s *Store) restoreUnknownSymlinkCapture(ctx context.Context, from, to string) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	parent, name, err := s.parent(from, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	destination, target, err := s.parent(to, false)
	if err != nil {
		return err
	}
	defer destination.Close()
	observed, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if err := renamePinnedNoReplace(parent, destination, name, target); err != nil {
		return err
	}
	restored, err := destination.Lstat(target)
	if err != nil || !os.SameFile(observed, restored) {
		return ErrChanged
	}
	return errors.Join(syncDirectory(parent), syncDirectory(destination))
}

// RestoreSymlink consumes only an authenticated domain Before/After pair.
// Unknown public names are preserved; an anchored original link is restored
// without opening or traversing its target directory.
func (s *Store) RestoreSymlink(ctx context.Context, before *SymlinkProof, after SymlinkProof) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.validSymlinkProof(after); err != nil {
		return err
	}
	if before != nil && (before.Path != after.Path || s.validSymlinkProof(*before) != nil) {
		return ErrChanged
	}
	if before != nil {
		if _, err := s.EntryMode(ctx, after.PreviousTemporary); err == nil {
			if err := s.CheckSymlinkFile(ctx, *before, after.PreviousTemporary); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	parent, name, err := s.parent(after.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	if _, err := parent.Lstat(name); err == nil {
		if before != nil && s.CheckSymlink(ctx, *before) == nil {
			return s.CleanupSymlink(ctx, after, before)
		}
		if err := s.removeSymlinkName(ctx, after, after.Path); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if before != nil {
		if err := s.CheckSymlinkFile(ctx, *before, before.Anchor); err != nil {
			return err
		}
		_, anchor := splitRelative(before.Anchor)
		if err := linkPinned(parent, parent, anchor, name); err != nil {
			return err
		}
		if err := s.CheckSymlink(ctx, *before); err != nil {
			return err
		}
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	return s.CleanupSymlink(ctx, after, before)
}

// CleanupSymlink validates retained namespace metadata; it deliberately
// does not unlink names. Each retained reference is bounded by the unit's
// transaction limit and remains available for exact recovery/maintenance.
func (s *Store) CleanupSymlink(ctx context.Context, after SymlinkProof, before *SymlinkProof) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.validSymlinkProof(after); err != nil {
		return err
	}
	for _, name := range []string{after.Temporary, after.Temporary + "-removed"} {
		if _, err := s.EntryMode(ctx, name); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := s.CheckSymlinkFile(ctx, after, name); err != nil {
			return err
		}
	}
	if before != nil {
		if _, err := s.EntryMode(ctx, after.PreviousTemporary); !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return err
			}
			if err := s.CheckSymlinkFile(ctx, *before, after.PreviousTemporary); err != nil {
				return err
			}
		}
	}
	return nil
}

// CaptureSymlink preserves a selected link at one caller-recorded sibling
// quarantine. A raced unknown object is conditionally restored, never deleted.
func (s *Store) CaptureSymlink(ctx context.Context, proof SymlinkProof, quarantine string) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.validSymlinkProof(proof); err != nil {
		return err
	}
	if path.Dir(quarantine) != path.Dir(proof.Path) {
		return ErrChanged
	}
	if _, err := components(quarantine); err != nil {
		return err
	}
	if err := s.CheckSymlink(ctx, proof); err != nil {
		return err
	}
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	_, target := splitRelative(quarantine)
	if err := renamePinnedNoReplace(parent, parent, name, target); err != nil {
		return err
	}
	if err := s.CheckSymlinkFile(ctx, proof, quarantine); err != nil {
		return errors.Join(ErrChanged, err, s.restoreUnknownSymlinkCapture(ctx, quarantine, proof.Path))
	}
	return syncDirectory(parent)
}
func (s *Store) RestoreCapturedSymlink(ctx context.Context, proof SymlinkProof, quarantine string) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if path.Dir(quarantine) != path.Dir(proof.Path) {
		return ErrChanged
	}
	if err := s.CheckSymlinkFile(ctx, proof, quarantine); err != nil {
		return err
	}
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	_, captured := splitRelative(quarantine)
	if err := renamePinnedNoReplace(parent, parent, captured, name); err != nil {
		return err
	}
	if err := s.CheckSymlink(ctx, proof); err != nil {
		return err
	}
	return syncDirectory(parent)
}

// PublishEmptyDirectory records the actual private staged directory identity
// before publishing it into an absent public name. It never adopts an already
// existing directory and never recursively deletes any version.
func (s *Store) PublishEmptyDirectory(ctx context.Context, relative, expectedParentID string, authorize func(EmptyDirectoryProof) error) (EmptyDirectoryProof, error) {
	var proof EmptyDirectoryProof
	if err := mutationContext(ctx); err != nil {
		return proof, err
	}
	if authorize == nil {
		return proof, ErrChanged
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return proof, err
	}
	defer parent.Close()
	if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return proof, ErrChanged
	}
	parentID, err := DirectoryIdentity(parent)
	if err != nil || parentID != expectedParentID || !nativeProofID(expectedParentID) {
		return proof, errors.Join(ErrChanged, err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return proof, err
	}
	temporary := ".tenetora-mode-dir-" + hex.EncodeToString(nonce[:])
	created, err := createPrivateDirectory(ctx, parent, temporary)
	if err != nil {
		return proof, err
	}
	defer created.Close()
	id, err := DirectoryIdentity(created)
	if err != nil {
		return proof, err
	}

	proof = EmptyDirectoryProof{Path: relative, Temporary: path.Join(path.Dir(relative), temporary), ParentID: parentID, NativeID: id}
	if err := syncDirectory(parent); err != nil {
		return proof, err
	}
	if err := authorize(proof); err != nil {
		return proof, err
	}
	live, _, err := s.parent(relative, false)
	if err != nil {
		return proof, err
	}
	same := sameDirectoryRoots(parent, live)
	_ = live.Close()
	if same != nil {
		return proof, ErrChanged
	}
	if err := checkCreatedDirectory(parent, temporary, created); err != nil {
		return proof, err
	}
	if err := renamePinnedNoReplace(parent, parent, temporary, name); err != nil {
		return proof, err
	}
	if err := checkCreatedDirectory(parent, name, created); err != nil {
		return proof, err
	}
	return proof, syncDirectory(parent)
}

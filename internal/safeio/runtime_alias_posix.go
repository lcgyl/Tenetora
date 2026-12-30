//go:build darwin || linux

package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path"
	"regexp"
)

var oldRuntimeAlias = lazypattern.New(`^\.\./releases/[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?-[a-f0-9]{64}/bin/tenetora$`)

func validRuntimeAlias(relative, target string) bool {
	return relative == "source" && target == "current" || relative == "bin/tenetora" && (target == "../current/bin/tenetora" || len(target) < 260 && oldRuntimeAlias.MatchString(target))
}
func (s *Store) validRuntimeAliasProof(p RuntimeAliasProof) error {
	if p.Format != "tenetora-runtime-alias-v1" || p.Root != s.Fingerprint() || !validRuntimeAlias(p.Path, p.Target) || !nativeProofID(p.FileID) || !nativeProofID(p.ParentID) || path.Dir(p.Path) != path.Dir(p.Anchor) || path.Dir(p.Path) != path.Dir(p.Temporary) || p.PreviousTemporary != p.Temporary+"-before" || !publicationAnchor.MatchString(path.Base(p.Anchor)) || !publicationTemporary.MatchString(path.Base(p.Temporary)) {
		return ErrChanged
	}
	return nil
}
func (s *Store) CheckRuntimeAlias(ctx context.Context, p RuntimeAliasProof, relative string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.validRuntimeAliasProof(p); err != nil {
		return err
	}
	if relative != p.Path && relative != p.Anchor && relative != p.Temporary && relative != p.PreviousTemporary {
		if path.Dir(relative) != path.Dir(p.Path) || !regexp.MustCompile(`^\.tenetora-write-[a-f0-9]{32}-before$`).MatchString(path.Base(relative)) {
			return ErrChanged
		}
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	id, err := DirectoryIdentity(parent)
	if err != nil || id != p.ParentID {
		return ErrChanged
	}
	info, err := parent.Lstat(name)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return errors.Join(ErrChanged, err)
	}
	fileID, err := publicationFileID(info)
	if err != nil || fileID != p.FileID {
		return ErrChanged
	}
	target, err := parent.Readlink(name)
	if err != nil || target != p.Target {
		return ErrChanged
	}
	anchor, err := parent.Lstat(path.Base(p.Anchor))
	if err != nil || !os.SameFile(info, anchor) {
		return ErrChanged
	}
	current, err := parent.Lstat(name)
	if err != nil || !os.SameFile(info, current) {
		return ErrChanged
	}
	live, _, err := s.parent(relative, false)
	if err != nil {
		return err
	}
	defer live.Close()
	return sameDirectoryRoots(parent, live)
}

// BindRuntimeAlias anchors an already domain-verified old launcher without
// replacing it. The caller persists its inode proof before a later capture.
func (s *Store) BindRuntimeAlias(ctx context.Context, relative, target string, selected fs.FileInfo, authorize func(RuntimeAliasProof) error) (out RuntimeAliasProof, returned error) {
	if selected == nil || authorize == nil || !validRuntimeAlias(relative, target) {
		return out, ErrChanged
	}
	if err := mutationContext(ctx); err != nil {
		return out, err
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	info, err := parent.Lstat(name)
	if err != nil || !os.SameFile(selected, info) || info.Mode()&os.ModeSymlink == 0 {
		return out, ErrChanged
	}
	text, err := parent.Readlink(name)
	if err != nil || text != target {
		return out, ErrChanged
	}
	out, err = runtimeAliasProof(s, parent, relative, target, info)
	if err != nil {
		return out, err
	}
	if err := linkPinned(parent, parent, name, path.Base(out.Anchor)); err != nil {
		return out, err
	}
	if err := s.CheckRuntimeAlias(ctx, out, relative); err != nil {
		return out, err
	}
	if err := syncDirectory(parent); err != nil {
		return out, err
	}
	if err := authorize(out); err != nil {
		return out, err
	}
	return out, nil
}
func runtimeAliasProof(s *Store, parent *os.Root, relative, target string, info fs.FileInfo) (RuntimeAliasProof, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return RuntimeAliasProof{}, err
	}
	suffix := hex.EncodeToString(nonce[:])
	parentID, err := DirectoryIdentity(parent)
	if err != nil {
		return RuntimeAliasProof{}, err
	}
	id, err := publicationFileID(info)
	if err != nil {
		return RuntimeAliasProof{}, err
	}
	temp := path.Join(path.Dir(relative), ".tenetora-write-"+suffix)
	return RuntimeAliasProof{"tenetora-runtime-alias-v1", s.Fingerprint(), relative, parentID, id, target, path.Join(path.Dir(relative), ".tenetora-init-pub-"+suffix), temp, temp + "-before"}, nil
}

// PublishRuntimeAlias only publishes the two fixed native-runtime aliases. It
// captures an exact old inode, then publishes exclusively; it never replaces a
// public name occupied by an unrecognized concurrent writer.
func (s *Store) PublishRuntimeAlias(ctx context.Context, relative, target string, previous *RuntimeAliasProof, authorize func(RuntimeAliasProof) error) (out RuntimeAliasProof, returned error) {
	if !validRuntimeAlias(relative, target) || authorize == nil {
		return out, ErrChanged
	}
	if err := mutationContext(ctx); err != nil {
		return out, err
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	if previous != nil {
		if previous.Path != relative || s.CheckRuntimeAlias(ctx, *previous, relative) != nil {
			return out, ErrChanged
		}
	} else if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return out, ErrChanged
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return out, err
	}
	temp := ".tenetora-write-" + hex.EncodeToString(nonce[:])
	if err := parent.Symlink(target, temp); err != nil {
		return out, err
	}
	info, err := parent.Lstat(temp)
	if err != nil {
		return out, err
	}
	out, err = runtimeAliasProof(s, parent, relative, target, info)
	if err != nil {
		return out, err
	}
	// Keep the actual created temporary in the persisted proof.
	out.Temporary = path.Join(path.Dir(relative), temp)
	out.PreviousTemporary = out.Temporary + "-before"
	if err := linkPinned(parent, parent, temp, path.Base(out.Anchor)); err != nil {
		return out, err
	}
	if err := syncDirectory(parent); err != nil {
		return out, err
	}
	if err := authorize(out); err != nil {
		return out, err
	}
	if err := s.runtimeAliasStep(ctx, "before-capture", parent, name); err != nil {
		return out, err
	}
	if previous != nil {
		if err := s.CheckRuntimeAlias(ctx, *previous, relative); err != nil {
			return out, err
		}
		if err := renamePinnedNoReplace(parent, parent, name, path.Base(out.PreviousTemporary)); err != nil {
			return out, err
		}
		if err := s.CheckRuntimeAlias(ctx, *previous, out.PreviousTemporary); err != nil {
			// The capture might contain a foreign inode. Restore it only to absence.
			restore := renamePinnedNoReplace(parent, parent, path.Base(out.PreviousTemporary), name)
			return out, errors.Join(ErrChanged, err, restore)
		}
	}
	if err := s.runtimeAliasStep(ctx, "after-capture", parent, name); err != nil {
		return out, err
	}
	if err := s.finishRuntimeAlias(ctx, out, previous); err != nil {
		return out, err
	}
	return out, nil
}
func (s *Store) runtimeAliasStep(ctx context.Context, phase string, parent *os.Root, name string) error {
	if s.fixedTransition != nil {
		if err := s.fixedTransition("runtime-alias-"+phase, parent, name); err != nil {
			return err
		}
	}
	return mutationContext(ctx)
}
func (s *Store) finishRuntimeAlias(ctx context.Context, after RuntimeAliasProof, before *RuntimeAliasProof) error {
	if err := s.CheckRuntimeAlias(ctx, after, after.Anchor); err != nil {
		return err
	}
	parent, name, err := s.parent(after.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := s.runtimeAliasStep(ctx, "before-publication", parent, name); err != nil {
		return err
	}
	if err := linkPinned(parent, parent, path.Base(after.Anchor), name); err != nil {
		return err
	}
	if err := s.runtimeAliasStep(ctx, "after-publication", parent, name); err != nil {
		return err
	}
	if err := s.CheckRuntimeAlias(ctx, after, after.Path); err != nil {
		return err
	}
	return syncDirectory(parent)
}

// ResumeRuntimeAlias settles only recorded original/proposal inodes. Unknown
// names remain untouched. It never treats matching link text as ownership.
func (s *Store) ResumeRuntimeAlias(ctx context.Context, after RuntimeAliasProof, before *RuntimeAliasProof) error {
	if s.CheckRuntimeAlias(ctx, after, after.Path) == nil {
		parent, _, err := s.parent(after.Path, false)
		if err != nil {
			return err
		}
		defer parent.Close()
		return syncDirectory(parent)
	}
	if err := s.CheckRuntimeAlias(ctx, after, after.Anchor); err != nil {
		return err
	}
	parent, name, err := s.parent(after.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	if _, err := parent.Lstat(name); err == nil {
		if before == nil || s.CheckRuntimeAlias(ctx, *before, before.Path) != nil {
			return ErrChanged
		}
		if err := renamePinnedNoReplace(parent, parent, name, path.Base(after.PreviousTemporary)); err != nil {
			return err
		}
		if err := s.CheckRuntimeAlias(ctx, *before, after.PreviousTemporary); err != nil {
			restore := renamePinnedNoReplace(parent, parent, path.Base(after.PreviousTemporary), name)
			return errors.Join(ErrChanged, err, restore)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if before != nil {
		if err := s.CheckRuntimeAlias(ctx, *before, after.PreviousTemporary); err != nil {
			return err
		}
	}
	return s.finishRuntimeAlias(ctx, after, before)
}

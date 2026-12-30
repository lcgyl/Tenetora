//go:build windows

package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

const windowsCurrentJunctionStageFormat = "tenetora-windows-current-junction-stage-v1"

// Both original objects are created as private siblings outside the home.
// The owning journal records this full proof before either enters the home.
type WindowsCurrentJunctionStageProof struct {
	Format         string       `json:"format"`
	ParentID       string       `json:"parent_id"`
	ParentSecurity string       `json:"parent_security"`
	AnchorSecurity string       `json:"anchor_security"`
	Proof          SymlinkProof `json:"proof"`
}

func (s *Store) validateCurrentJunctionStage(p WindowsCurrentJunctionStageProof) error {
	proof := p.Proof
	id, ok := strings.CutPrefix(proof.TargetRoot, "releases/")
	kind, kindErr := windowsDirectoryLinkKindFor(proof.Format)
	validRole := kindErr == nil && kind.junction && (!kind.fixedAlias && proof.Path == "current" && ok && privateRuntimeRelease.MatchString(id) || kind.fixedAlias && windowsFixedRuntimeAlias(proof.Path, proof.TargetRoot))
	if p.Format != windowsCurrentJunctionStageFormat || p.ParentID == "" || p.ParentSecurity == "" || p.AnchorSecurity == "" ||
		!validRole || path.Dir(proof.Path) != "." || path.Dir(proof.Temporary) != "." || path.Dir(proof.Anchor) != "." {
		return ErrChanged
	}
	return s.validWindowsSymlinkProof(proof)
}

func readCurrentStageAnchor(ctx context.Context, parent *os.Root, name string, p WindowsCurrentJunctionStageProof, mutate bool) (*os.File, error) {
	return readCurrentStageAnchorWithClose(ctx, parent, name, p, mutate, nil)
}

func readCurrentStageAnchorWithClose(ctx context.Context, parent *os.Root, name string, p WindowsCurrentJunctionStageProof, mutate bool, beforeParentClose func(*os.File)) (result *os.File, returned error) {
	pinned, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	var opened *os.File
	defer func() {
		if beforeParentClose != nil {
			beforeParentClose(pinned)
		}
		returned = errors.Join(returned, pinned.Close())
		if returned != nil && opened != nil {
			returned = errors.Join(returned, opened.Close())
			result = nil
		}
	}()
	access := uint32(0x00120089)
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	if mutate {
		access |= windowsLinkDeleteAccess
		share = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE
	}
	file, err := windowsOpenLeaf(pinned, name, access, windowsFileOpen, windowsNonDirectory, share, nil)
	if err != nil {
		return nil, err
	}
	opened = file
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return nil, err
	}
	id, err := publicationHandleID(file)
	if err != nil || id != p.Proof.AnchorFileID {
		return nil, errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(file)
	if err != nil || security != p.AnchorSecurity {
		return nil, errors.Join(ErrChanged, err)
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(raw) > 16384 {
		return nil, errors.Join(ErrChanged, err)
	}
	kind, kindErr := windowsDirectoryLinkKindFor(p.Proof.Format)
	if kindErr != nil {
		return nil, kindErr
	}
	expected, err := json.Marshal(windowsDirectoryLinkAnchor{Format: kind.anchorFormat, Proof: p.Proof})
	if err != nil {
		return nil, err
	}
	expected = append(expected, '\n')
	if !bytes.Equal(raw, expected) {
		return nil, ErrChanged
	}
	if _, err := publicationFileIDAt(parent, name, file); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return file, nil
}

// CheckWindowsCurrentJunctionStage admits each original object at exactly one
// of its two predetermined locations. It performs no acquisition or mutation.
func (s *Store) CheckWindowsCurrentJunctionStage(ctx context.Context, p WindowsCurrentJunctionStageProof) (linkInHome, anchorInHome bool, returned error) {
	if err := s.validateCurrentJunctionStage(p); err != nil {
		return false, false, err
	}
	metadata, err := windowsCheckExpectedOwnedDirectory(ctx, s, ".", p.Proof.ParentID)
	if err != nil {
		return false, false, err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	kind, _ := windowsDirectoryLinkKindFor(p.Proof.Format)
	backing := p.Proof.TargetRoot
	if kind.fixedAlias {
		backing = "."
	}
	target, err := windowsCheckExpectedOwnedDirectory(ctx, s, backing, p.Proof.TargetID)
	if err != nil {
		return false, false, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	source, parent, err := s.immutableStageParent(ctx, true)
	if err != nil {
		return false, false, err
	}
	defer func() { returned = errors.Join(returned, parent.file.Close(), source.Close()) }()
	if parent.id.String() != p.ParentID || parent.security != p.ParentSecurity {
		return false, false, ErrChanged
	}
	for index, name := range []string{p.Proof.Temporary, p.Proof.Anchor} {
		from, err := stageLeafPresent(source.root, name)
		if err != nil {
			return false, false, err
		}
		to, err := stageLeafPresent(s.root, name)
		if err != nil {
			return false, false, err
		}
		if from == to {
			return false, false, ErrChanged
		}
		selected := source.root
		if to {
			selected = s.root
		}
		if index == 0 {
			link, err := windowsSelectDirectoryLinkKind(selected, name, false, false, kind)
			if err != nil {
				return false, false, err
			}
			matches := link.identity.String() == p.Proof.FileID && link.target == p.Proof.Target && link.profile == p.Proof.NativeProfile
			if err := link.Close(); err != nil {
				return false, false, err
			}
			if !matches {
				return false, false, ErrChanged
			}
			linkInHome = to
		} else {
			file, err := readCurrentStageAnchor(ctx, selected, name, p, false)
			if err != nil {
				return false, false, err
			}
			if err := file.Close(); err != nil {
				return false, false, err
			}
			anchorInHome = to
		}
		fromAfter, err := stageLeafPresent(source.root, name)
		if err != nil {
			return false, false, err
		}
		toAfter, err := stageLeafPresent(s.root, name)
		if err != nil {
			return false, false, err
		}
		if fromAfter != from || toAfter != to {
			return false, false, ErrChanged
		}
	}
	return linkInHome, anchorInHome, errors.Join(parent.check(ctx), metadata.CheckDirectory(ctx, s, "."), target.CheckDirectory(ctx, s, backing))
}

type windowsCurrentStageHooks struct {
	afterCreate func(int, WindowsCurrentJunctionStageProof) error
	afterMove   func(int) error
}

// PrepareWindowsCurrentJunctionStaged prepares only the original temporary
// junction and anchor. Activation remains ResumeWindowsDirectoryJunction after
// the domain durably records the returned canonical SymlinkProof.
func (s *Store) PrepareWindowsCurrentJunctionStaged(ctx context.Context, targetRoot, homeID, targetID string, previous *SymlinkProof, stage *WindowsCurrentJunctionStageProof, authorize func(WindowsCurrentJunctionStageProof) error) (SymlinkProof, error) {
	return s.prepareWindowsCurrentJunctionStaged(ctx, targetRoot, homeID, targetID, previous, stage, authorize, nil)
}

func (s *Store) PrepareWindowsRuntimeAliasStaged(ctx context.Context, relative string, current SymlinkProof, stage *WindowsCurrentJunctionStageProof, authorize func(WindowsCurrentJunctionStageProof) error) (SymlinkProof, error) {
	if current.Path != "current" {
		return SymlinkProof{}, ErrChanged
	}
	if err := s.CheckSymlink(ctx, current); err != nil {
		return SymlinkProof{}, err
	}
	target := "current"
	if relative == "bin" {
		target = "current/bin"
	}
	if !windowsFixedRuntimeAlias(relative, target) {
		return SymlinkProof{}, ErrChanged
	}
	kind, _ := windowsDirectoryLinkKindFor(windowsRuntimeAliasFormat)
	return s.prepareWindowsRuntimeLinkStaged(ctx, relative, target, current.ParentID, current.ParentID, nil, stage, authorize, kind, nil)
}

func (s *Store) prepareWindowsCurrentJunctionStaged(ctx context.Context, targetRoot, homeID, targetID string, previous *SymlinkProof, stage *WindowsCurrentJunctionStageProof, authorize func(WindowsCurrentJunctionStageProof) error, hooks *windowsCurrentStageHooks) (result SymlinkProof, returned error) {
	kind, _ := windowsDirectoryLinkKindFor(windowsJunctionFormat)
	return s.prepareWindowsRuntimeLinkStaged(ctx, "current", targetRoot, homeID, targetID, previous, stage, authorize, kind, hooks)
}

func (s *Store) prepareWindowsRuntimeLinkStaged(ctx context.Context, relative, targetRoot, homeID, targetID string, previous *SymlinkProof, stage *WindowsCurrentJunctionStageProof, authorize func(WindowsCurrentJunctionStageProof) error, kind windowsDirectoryLinkKind, hooks *windowsCurrentStageHooks) (result SymlinkProof, returned error) {
	created, moved := false, false
	defer func() {
		if created {
			returned = markWindowsCreationEffect(returned)
		}
		if moved {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return result, err
	}
	if authorize == nil {
		return result, ErrChanged
	}
	id, ok := strings.CutPrefix(targetRoot, "releases/")
	if !kind.junction || kind.fixedAlias && !windowsFixedRuntimeAlias(relative, targetRoot) || !kind.fixedAlias && (relative != "current" || !ok || !privateRuntimeRelease.MatchString(id)) {
		return result, ErrChanged
	}
	home, err := windowsCheckExpectedOwnedDirectory(ctx, s, ".", homeID)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, home.Close()) }()
	backing := targetRoot
	if kind.fixedAlias {
		backing = "."
	}
	target, err := windowsCheckExpectedOwnedDirectory(ctx, s, backing, targetID)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	if previous != nil {
		if previous.Path != relative {
			return result, ErrChanged
		}
		if err := s.CheckSymlink(ctx, *previous); err != nil {
			return result, err
		}
	} else if _, err := s.root.Lstat(relative); !errors.Is(err, fs.ErrNotExist) {
		return result, ErrChanged
	}
	source, parent, err := s.immutableStageParent(ctx, false)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parent.file.Close(), source.Close()) }()
	p := WindowsCurrentJunctionStageProof{}
	if stage != nil {
		p = *stage
		if p.Proof.Path != relative || p.Proof.Format != kind.format || p.Proof.TargetRoot != targetRoot || p.Proof.TargetID != targetID || p.Proof.ParentID != homeID || parent.id.String() != p.ParentID || parent.security != p.ParentSecurity {
			return result, ErrChanged
		}
		if _, _, err := s.CheckWindowsCurrentJunctionStage(ctx, p); err != nil {
			return result, err
		}
	} else {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return result, err
		}
		suffix := hex.EncodeToString(nonce[:])
		temp := ".tenetora-write-" + suffix
		anchor := ".tenetora-init-pub-" + suffix
		text := filepath.Join(s.Path(), filepath.FromSlash(targetRoot))
		link, err := windowsCreateOwnDirectoryLinkKind(ctx, source.root, temp, text, kind)
		if err != nil {
			return result, err
		}
		created = true
		p = WindowsCurrentJunctionStageProof{Format: windowsCurrentJunctionStageFormat, ParentID: parent.id.String(), ParentSecurity: parent.security,
			Proof: SymlinkProof{Format: kind.format, Root: s.Fingerprint(), Path: relative, Anchor: anchor, Temporary: temp, PreviousTemporary: temp + "-before", ParentID: homeID, FileID: link.identity.String(), Target: text, TargetRoot: targetRoot, TargetID: targetID, SHA: contentDigest([]byte(text)), NativeProfile: link.profile}}
		if err := link.Close(); err != nil {
			return result, err
		}
		if hooks != nil && hooks.afterCreate != nil {
			if err := hooks.afterCreate(0, p); err != nil {
				return result, err
			}
		}
		if err := s.writeWindowsLinkAnchor(ctx, source.root, &p.Proof); err != nil {
			return result, err
		}
		anchorFile, err := windowsOpenLeaf(parent.file, anchor, 0x00120089, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
		if err != nil {
			return result, err
		}
		anchorID, idErr := publicationHandleID(anchorFile)
		p.AnchorSecurity, err = windowsSecuritySnapshot(anchorFile)
		if closeErr := anchorFile.Close(); idErr != nil || err != nil || closeErr != nil || anchorID != p.Proof.AnchorFileID {
			return result, errors.Join(ErrChanged, idErr, err, closeErr)
		}
		if hooks != nil && hooks.afterCreate != nil {
			if err := hooks.afterCreate(1, p); err != nil {
				return result, err
			}
		}
		if _, _, err := s.CheckWindowsCurrentJunctionStage(ctx, p); err != nil {
			return result, err
		}
		if err := authorize(p); err != nil {
			return result, err
		}
	}
	for index, name := range []string{p.Proof.Temporary, p.Proof.Anchor} {
		linkHere, anchorHere, err := s.CheckWindowsCurrentJunctionStage(ctx, p)
		if err != nil {
			return result, err
		}
		if index == 0 && linkHere || index == 1 && anchorHere {
			continue
		}
		if index == 0 {
			link, err := windowsSelectDirectoryLinkKind(source.root, name, true, false, kind)
			if err != nil {
				return result, err
			}
			if link.identity.String() != p.Proof.FileID || link.target != p.Proof.Target || link.profile != p.Proof.NativeProfile {
				_ = link.Close()
				return result, ErrChanged
			}
			err = windowsMoveOwnLinkHeld(ctx, source.root, s.root, name, name, link)
			var effect interface{ NamespaceApplied() bool }
			moved = moved || err == nil || errors.As(err, &effect) && effect.NamespaceApplied()
			if err := errors.Join(err, link.Close()); err != nil {
				return result, err
			}
		} else {
			file, err := readCurrentStageAnchor(ctx, source.root, name, p, true)
			if err != nil {
				return result, err
			}
			destination, _, err := windowsPinnedDirectory(s.root)
			if err != nil {
				_ = file.Close()
				return result, err
			}
			didMove, renameErr := windowsRenameOriginal(parent.file, destination, name, name, file, p.Proof.AnchorFileID)
			moved = moved || didMove
			if err := errors.Join(renameErr, file.Close(), destination.Close()); err != nil {
				return result, err
			}
			if !didMove {
				return result, ErrChanged
			}
		}
		if hooks != nil && hooks.afterMove != nil {
			if err := hooks.afterMove(index); err != nil {
				return result, err
			}
		}
	}
	if err := errors.Join(windowsSyncDirectory(source.root), windowsSyncDirectory(s.root)); err != nil {
		return result, err
	}
	if linkHere, anchorHere, err := s.CheckWindowsCurrentJunctionStage(ctx, p); err != nil || !linkHere || !anchorHere {
		return result, errors.Join(ErrChanged, err)
	}
	if err := s.CheckSymlinkFile(ctx, p.Proof, p.Proof.Temporary); err != nil {
		return result, err
	}
	if err := errors.Join(home.CheckDirectory(ctx, s, "."), target.CheckDirectory(ctx, s, backing)); err != nil {
		return result, err
	}
	return p.Proof, nil
}

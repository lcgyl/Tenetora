//go:build windows

package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const windowsImmutableStageFormat = "tenetora-windows-immutable-stage-v1"
const windowsImmutableStagePrefix = ".tenetora-immutable-stage-"

// WindowsImmutableReleaseStageProof is issued only after all original stage
// objects and their barriers are known. Version describes the prospective
// canonical location; it is not a published version until those same objects
// move there. The owning domain must authenticate this proof in its journal.
type WindowsImmutableReleaseStageProof struct {
	Format         string                       `json:"format"`
	Name           string                       `json:"name"`
	ParentID       string                       `json:"parent_id"`
	ParentSecurity string                       `json:"parent_security"`
	Version        WindowsImmutableReleaseProof `json:"version"`
}

func cloneWindowsImmutableStage(p WindowsImmutableReleaseStageProof) WindowsImmutableReleaseStageProof {
	p.Version = windowsImmutableProofCopy(p.Version)
	return p
}

func validateWindowsImmutableStage(p WindowsImmutableReleaseStageProof) error {
	nonce, ok := strings.CutPrefix(p.Name, windowsImmutableStagePrefix)
	if p.Format != windowsImmutableStageFormat || !ok || len(nonce) != 32 || p.ParentID == "" || p.ParentSecurity == "" ||
		len(p.Version.Nodes) != 4 || len(p.Version.Security) != 4 || p.Version.Format != windowsImmutableReleaseFormat ||
		!privateRuntimeRelease.MatchString(p.Version.ReleaseID) || len(p.Version.ReleaseID) <= 65 ||
		p.Version.ReleaseID[len(p.Version.ReleaseID)-64:] != p.Version.ManifestSHA256 {
		return ErrChanged
	}
	if _, err := hex.DecodeString(nonce); err != nil || strings.ToLower(nonce) != nonce {
		return ErrChanged
	}
	return nil
}

// The source is a sibling of the selected home, never a path provided by a
// decoded stage. The live home ID must connect this parent to the original
// Store before any creation or move is attempted.
func (s *Store) immutableStageParent(ctx context.Context, readonly bool) (_ *Store, _ *windowsCreationParent, returned error) {
	var parent *Store
	var err error
	if readonly {
		parent, err = OpenInput(filepath.Dir(s.Path()))
	} else {
		parent, err = Open(filepath.Dir(s.Path()))
	}
	if err != nil {
		return nil, nil, err
	}
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, parent.Close())
		}
	}()
	selected, err := selectWindowsCreationParent(ctx, parent.root)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if !keep {
			returned = errors.Join(returned, selected.file.Close())
		}
	}()
	file, err := windowsOpenLeaf(selected.file, filepath.Base(s.Path()), 0x00120089, windowsFileOpen, windowsDirectoryFile,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return nil, nil, err
	}
	id, readErr := windowsHandleIdentity(file, true)
	homeID, homeErr := windowsStoreDirectoryID(ctx, s.root)
	if err := errors.Join(readErr, homeErr, file.Close()); err != nil || id.String() != homeID {
		return nil, nil, errors.Join(ErrChanged, err)
	}
	if err := selected.check(ctx); err != nil {
		return nil, nil, err
	}
	keep = true
	return parent, selected, nil
}

func stageLeafPresent(parent *os.Root, name string) (bool, error) {
	_, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// CheckWindowsImmutableReleaseStage is read-only. It admits exactly one
// original location and all four original objects, never a prefix exemption.
func (s *Store) CheckWindowsImmutableReleaseStage(ctx context.Context, p WindowsImmutableReleaseStageProof) (published bool, returned error) {
	if err := validateWindowsImmutableStage(p); err != nil {
		return false, err
	}
	if p.Version.Home != s.Fingerprint() {
		return false, ErrChanged
	}
	homeID, err := windowsStoreDirectoryID(ctx, s.root)
	if err != nil || homeID != p.Version.HomeID {
		return false, errors.Join(ErrChanged, err)
	}
	source, sourceParent, err := s.immutableStageParent(ctx, true)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, sourceParent.file.Close(), source.Close()) }()
	if sourceParent.id.String() != p.ParentID || sourceParent.security != p.ParentSecurity {
		return false, ErrChanged
	}
	destination, name, err := s.parent("releases/"+p.Version.ReleaseID, false)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, destination.Close()) }()
	targetParent, err := selectWindowsCreationParent(ctx, destination)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, targetParent.file.Close()) }()
	if targetParent.id.String() != p.Version.ParentID || targetParent.security != p.Version.ParentSecurity {
		return false, ErrChanged
	}
	from, err := stageLeafPresent(source.root, p.Name)
	if err != nil {
		return false, err
	}
	to, err := stageLeafPresent(destination, name)
	if err != nil {
		return false, err
	}
	if from == to {
		return false, ErrChanged
	}
	selected, root, leaf := sourceParent, source.root, p.Name
	if to {
		selected, root, leaf = targetParent, destination, name
	}
	// The outer scopes own the selected parent handles; close only node handles.
	tree := &windowsRuntimeTree{parent: selected}
	defer func() { tree.parent = nil; returned = errors.Join(returned, tree.close()) }()
	if err := checkWindowsImmutableNodes(ctx, tree, root, leaf, nil, p.Version); err != nil {
		return false, err
	}
	fromAfter, err := stageLeafPresent(source.root, p.Name)
	if err != nil {
		return false, err
	}
	toAfter, err := stageLeafPresent(destination, name)
	if err != nil {
		return false, err
	}
	if fromAfter != from || toAfter != to {
		return false, ErrChanged
	}
	return to, errors.Join(sourceParent.check(ctx), targetParent.check(ctx))
}

// PublishWindowsImmutableReleaseStaged builds outside the managed home. The
// complete original stage is journaled before an original object can enter
// releases/. Unissued leftovers stay outside the home and are never adopted.
func (s *Store) PublishWindowsImmutableReleaseStaged(ctx context.Context, image WindowsReleaseStoreImage, previous *WindowsImmutableReleaseStageProof, authorize func(WindowsImmutableReleaseStageProof) error) (proof WindowsImmutableReleaseProof, out WindowsReleaseStoreOutcome, returned error) {
	return s.publishWindowsImmutableReleaseStaged(ctx, image, previous, authorize, nil)
}

type windowsImmutableStageHooks struct {
	afterNodeCreated func(*windowsRuntimeNode)
	afterMove        func() error
}

func (s *Store) publishWindowsImmutableReleaseStaged(ctx context.Context, image WindowsReleaseStoreImage, previous *WindowsImmutableReleaseStageProof, authorize func(WindowsImmutableReleaseStageProof) error, hooks *windowsImmutableStageHooks) (proof WindowsImmutableReleaseProof, out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "immutable-stage"
	privateCreated := false
	defer func() {
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated || privateCreated || previous != nil || out.ReleasePublished
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return proof, out, err
	}
	if authorize == nil {
		return proof, out, ErrChanged
	}
	var err error
	image, err = windowsImmutableReleaseImage(image)
	if err != nil {
		return proof, out, err
	}
	destination, name, err := s.parent("releases/"+image.ReleaseID, false)
	if err != nil {
		return proof, out, err
	}
	defer func() { returned = errors.Join(returned, destination.Close()) }()
	targetParent, err := selectWindowsCreationParent(ctx, destination)
	if err != nil {
		return proof, out, err
	}
	targetOwned := true
	defer func() {
		if targetOwned {
			returned = errors.Join(returned, targetParent.file.Close())
		}
	}()
	source, sourceParent, err := s.immutableStageParent(ctx, false)
	if err != nil {
		return proof, out, err
	}
	defer func() { returned = errors.Join(returned, source.Close()) }()
	tree := &windowsRuntimeTree{parent: sourceParent}
	if hooks != nil {
		tree.afterNodeCreated = hooks.afterNodeCreated
	}
	defer func() {
		out.MaybeCreated = out.MaybeCreated || tree.uncertain
		returned = errors.Join(returned, tree.close())
	}()
	homeID, err := windowsStoreDirectoryID(ctx, s.root)
	if err != nil {
		return proof, out, err
	}
	stage := WindowsImmutableReleaseStageProof{}
	published := false
	if previous != nil {
		stage = cloneWindowsImmutableStage(*previous)
		if stage.Version.ReleaseID != image.ReleaseID || stage.Version.ManifestSHA256 != image.ManifestSHA256 {
			return proof, out, ErrChanged
		}
		published, err = s.CheckWindowsImmutableReleaseStage(ctx, stage)
		if err != nil {
			return proof, out, err
		}
		if sourceParent.id.String() != stage.ParentID || sourceParent.security != stage.ParentSecurity || targetParent.id.String() != stage.Version.ParentID || targetParent.security != stage.Version.ParentSecurity {
			return proof, out, ErrChanged
		}
		parent, leaf := source.root, stage.Name
		if published {
			parent, leaf = destination, name
			tree.parent = targetParent
			targetOwned = false
			if err := sourceParent.file.Close(); err != nil {
				return proof, out, err
			}
		}
		if err := checkWindowsImmutableNodes(ctx, tree, parent, leaf, &image, stage.Version); err != nil {
			return proof, out, err
		}
	} else {
		if present, err := stageLeafPresent(destination, name); err != nil || present {
			return proof, out, errors.Join(fs.ErrExist, err)
		}
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return proof, out, err
		}
		stage = WindowsImmutableReleaseStageProof{Format: windowsImmutableStageFormat, Name: windowsImmutableStagePrefix + hex.EncodeToString(nonce[:]), ParentID: sourceParent.id.String(), ParentSecurity: sourceParent.security,
			Version: WindowsImmutableReleaseProof{Format: windowsImmutableReleaseFormat, Home: s.Fingerprint(), HomeID: homeID, ParentID: targetParent.id.String(), ParentSecurity: targetParent.security, ReleaseID: image.ReleaseID, ManifestSHA256: image.ManifestSHA256}}
		out.RecoveryPath = filepath.Join(source.Path(), stage.Name)
		for index := 0; index < 4; index++ {
			parent, leaf, relative := source.root, stage.Name, ""
			var content []byte
			switch index {
			case 1:
				parent = tree.nodes[0].root
				leaf, relative = "bin", "bin"
			case 2:
				parent = tree.nodes[1].root
				leaf, relative = "tenetora.exe", "bin/tenetora.exe"
				content = image.Binary
			case 3:
				parent = tree.nodes[0].root
				leaf, relative = "manifest.json", "manifest.json"
				content = image.Manifest
			}
			node, err := tree.add(ctx, parent, leaf, relative, content, index < 2, true)
			privateCreated = privateCreated || len(tree.nodes) != 0
			if err != nil {
				return proof, out, err
			}
			if index >= 2 {
				if err := tree.flushFile(ctx, node); err != nil {
					return proof, out, err
				}
				if err := windowsRuntimeSealNode(ctx, node); err != nil {
					return proof, out, err
				}
			}
		}
		if err := tree.flushDirectories(ctx); err != nil {
			return proof, out, err
		}
		if err := windowsSyncDirectory(source.root); err != nil {
			return proof, out, err
		}
		stage.Version, err = windowsImmutableCheckpoint(ctx, tree, stage.Version)
		if err != nil {
			return proof, out, err
		}
		if err := authorize(cloneWindowsImmutableStage(stage)); err != nil {
			return proof, out, err
		}
	}
	if !published {
		moved, err := tree.moveTo(ctx, targetParent, name, nil)
		if moved {
			targetOwned = false
			out.TargetWrites = true
			published = true
		}
		if err != nil {
			return proof, out, err
		}
		if !moved {
			return proof, out, ErrChanged
		}
		if hooks != nil && hooks.afterMove != nil {
			if err := hooks.afterMove(); err != nil {
				return proof, out, err
			}
		}
	}
	if err := windowsSyncDirectory(source.root); err != nil {
		return proof, out, err
	}
	if err := windowsSyncDirectory(destination); err != nil {
		return proof, out, err
	}
	if err := tree.check(ctx); err != nil {
		return proof, out, err
	}
	opened := tree
	if tree.detached {
		opened, err = tree.reopen(ctx)
		if err != nil {
			return proof, out, err
		}
		defer func() { returned = errors.Join(returned, opened.closeDescendants()) }()
	}
	barrier, err := windowsStoreObservedRelease(ctx, opened, image.ReleaseID, opened.nodes[2], opened.nodes[3])
	if err != nil {
		return proof, out, err
	}
	proof = windowsImmutableProofCopy(stage.Version)
	out.ReleaseProof = &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: homeID}
	out.ReleasePublished, out.Durable, out.RecoveryRequired = true, true, false
	out.RecoveryPath = "releases/" + image.ReleaseID
	out.Phase = "immutable-version-complete"
	return proof, out, nil
}

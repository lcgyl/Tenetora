package nativeinstall

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const freshStagePrefix = ".tenetora-runtime-stage-"

func freshStageProof(ctx context.Context, parent *safeio.Store, stage *os.Root, name, final string, bundle Bundle) (_ string, returned error) {
	store, err := safeio.Open(filepath.Join(parent.Path(), name))
	if err != nil {
		return "", err
	}
	i := &nativeInspection{store: store, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}}
	defer func() { returned = errors.Join(returned, i.close()) }()
	raw, err := i.readPrivate(ctx, ReceiptPath, strictjson.MaxBytes, 0600)
	if err != nil {
		return "", err
	}
	receipt, err := DecodeReceipt(raw)
	id := releaseID(bundle)
	if err != nil || receipt.Format != ReceiptFormat || receipt.HomeFingerprint != digest([]byte(final)) ||
		receipt.ManifestSHA256 != bundle.ManifestSHA256 || receipt.ReleaseID != id {
		return "", errors.Join(safeio.ErrChanged, err)
	}
	if _, err := selectStoredRelease(ctx, i, id); err != nil {
		return "", err
	}
	if _, err := i.privateMetadata(ctx, "bin", "directory", 0700); err != nil {
		return "", err
	}
	root, err := i.metadata["."].Facts()
	stageID, idErr := safeio.DirectoryIdentity(stage)
	if err != nil || idErr != nil || root.NativeID != stageID {
		return "", errors.Join(safeio.ErrChanged, err, idErr)
	}
	i.launcher = Launcher{Kind: "symlink", Path: "bin/tenetora", Target: launcherTarget(id)}
	i.linkInfo, err = stage.Lstat(i.launcher.Path)
	linkID := nativeLinkIdentity(i.linkInfo)
	if err != nil || linkID == "" {
		return "", errors.Join(safeio.ErrChanged, err)
	}
	entries, err := store.ReadRootDirBounded(ctx, 3)
	if err != nil || len(entries) != 3 {
		return "", errors.Join(safeio.ErrChanged, err)
	}
	for _, path := range []string{"bin", "releases"} {
		entries, err := store.ReadDirBounded(ctx, path, 1)
		if err != nil || len(entries) != 1 {
			return "", errors.Join(safeio.ErrChanged, err)
		}
	}
	if err := i.check(ctx); err != nil {
		return "", err
	}
	identities := map[string]string{i.launcher.Path: linkID}
	for path, selected := range i.metadata {
		facts, err := selected.Facts()
		if err != nil {
			return "", err
		}
		identities[path] = facts.NativeID
	}
	raw, err = json.Marshal(identities)
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}

func resumeFreshStage(ctx context.Context, parent *safeio.Store, leaf, final string, bundle Bundle, proof FreshPublication, check func() error) (found, published bool, returned error) {
	suffix, ok := strings.CutPrefix(proof.Stage, freshStagePrefix)
	nonce, err := hex.DecodeString(suffix)
	if !ok || err != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != suffix ||
		proof.StageSHA256 == "" || proof.ManifestSHA256 != bundle.ManifestSHA256 {
		return false, false, safeio.ErrChanged
	}
	stage, err := parent.OpenDirectory(proof.Stage)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer func() { returned = errors.Join(returned, stage.Close()) }()
	id, err := safeio.DirectoryIdentity(stage)
	if err != nil || id != proof.RootID {
		return true, false, errors.Join(safeio.ErrChanged, err)
	}
	actual, err := freshStageProof(ctx, parent, stage, proof.Stage, final, bundle)
	if err != nil || actual != proof.StageSHA256 {
		return true, false, errors.Join(safeio.ErrChanged, err)
	}
	if err := check(); err != nil {
		return true, false, err
	}
	err = parent.MoveDirectory(ctx, proof.Stage, leaf, stage)
	if err == nil {
		actual, err := freshStageProof(ctx, parent, stage, leaf, final, bundle)
		if err != nil || actual != proof.StageSHA256 {
			return true, true, errors.Join(safeio.ErrChanged, err)
		}
		return true, true, nil
	}
	// A post-rename durability failure still leaves the selected image visible.
	current, currentErr := parent.OpenDirectory(leaf)
	if currentErr != nil {
		return true, false, err
	}
	defer func() { returned = errors.Join(returned, current.Close()) }()
	activeID, identityErr := safeio.DirectoryIdentity(current)
	return true, identityErr == nil && activeID == id, errors.Join(err, identityErr)
}

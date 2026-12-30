package nativeinstall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const inspectEntryLimit = 4096

type nativeInspection struct {
	store               *safeio.Store
	metadata            map[string]*safeio.MetadataVersion
	inputs              map[string]*safeio.InputVersion
	linkInfo            fs.FileInfo
	launcher            Launcher
	storeV3             bool
	storeLinks          map[string]fs.FileInfo
	storeTargets        map[string]string
	storeRegulars       map[string]bool // Exact files authenticated by original publication proofs.
	platformStore       any
	copyResumeRelease   string                      // Exact original checkpoint; empty in ordinary inspection.
	proposalCheck       func(context.Context) error // Exact original creator record/candidates.
	proposalPaths       []string
	proposalControlRead func(context.Context, int) ([]fs.DirEntry, error)
	extraChecks         []func(context.Context) error
	extraCloses         []func() error
}

func (i *nativeInspection) close() error {
	var err error
	for _, version := range i.inputs {
		err = errors.Join(err, version.Close())
	}
	for _, version := range i.metadata {
		err = errors.Join(err, version.Close())
	}
	for _, close := range i.extraCloses {
		err = errors.Join(err, close())
	}
	return errors.Join(err, i.store.Close())
}

func exactNativeMode(mode fs.FileMode, expected fs.FileMode) bool {
	return runtime.GOOS == "windows" || mode&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == expected
}

func (i *nativeInspection) privateMetadata(ctx context.Context, name, kind string, mode fs.FileMode) (*safeio.MetadataVersion, error) {
	if version := i.metadata[name]; version != nil {
		if err := version.Check(ctx, i.store, name); err != nil {
			return nil, err
		}
		return version, nil
	}
	limit := 10
	if i.storeV3 {
		limit = 16
	}
	if len(i.metadata) >= limit {
		return nil, errors.New("native inspection exceeds its fixed execution metadata set")
	}
	version, err := i.store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	facts, err := version.Facts()
	if err != nil || !facts.OwnerVerified || facts.Kind != kind || !exactNativeMode(facts.Mode, mode) {
		version.Close()
		return nil, errors.New("native execution resource owner, kind or private permissions are unsafe")
	}
	i.metadata[name] = version
	return version, nil
}

func (i *nativeInspection) readPrivate(ctx context.Context, name string, limit int64, mode fs.FileMode) ([]byte, error) {
	metadata, err := i.privateMetadata(ctx, name, "file", mode)
	if err != nil {
		return nil, err
	}
	inputCountLimit := 4
	if i.storeV3 {
		inputCountLimit = 8
	}
	if len(i.inputs) >= inputCountLimit || i.inputs[name] != nil {
		return nil, errors.New("native inspection byte set is repeated or exceeds its fixed bound")
	}
	// A byte handle is authorized by the original private metadata before its
	// first Read. The original native ID/private profile remains selected; the
	// executable's 0700 mode does not widen private-state's 0600 contract.
	raw, version, err := i.store.SelectInputFromMetadata(ctx, name, limit, metadata)
	if err != nil {
		return nil, err
	}
	i.inputs[name] = version
	return raw, nil
}

func (i *nativeInspection) check(ctx context.Context) error {
	paths := []string{}
	for name := range i.metadata {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	for _, name := range paths {
		if err := i.metadata[name].Check(ctx, i.store, name); err != nil {
			return err
		}
	}
	paths = paths[:0]
	for name := range i.inputs {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	for _, name := range paths {
		if err := i.inputs[name].Check(ctx, i.store, name); err != nil {
			return err
		}
	}
	if i.linkInfo != nil {
		current, err := os.Lstat(filepath.Join(i.store.Path(), filepath.FromSlash(i.launcher.Path)))
		if err != nil || !os.SameFile(i.linkInfo, current) || !nativeLinkOwner(current) {
			return safeio.ErrChanged
		}
		target, err := i.store.ReadLink(i.launcher.Path)
		if err != nil || target != i.launcher.Target {
			return safeio.ErrChanged
		}
	}
	for name, selected := range i.storeLinks {
		current, err := os.Lstat(filepath.Join(i.store.Path(), filepath.FromSlash(name)))
		if err != nil || !os.SameFile(selected, current) || !nativeLinkOwner(current) {
			return safeio.ErrChanged
		}
		text, err := i.store.ReadLink(name)
		if err != nil || text != i.storeTargets[name] {
			return safeio.ErrChanged
		}
	}
	for _, check := range i.extraChecks {
		if err := check(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// InspectContext is the shared static native-layout reader. The fixed native
// execution set is selected with private-owner native metadata before bytes,
// verified from those same sealed bytes and checked again at return. Mutable
// auxiliary content belongs to its domain and is never execution authority.
// This reader does not execute programs, enable writers or retain returned FDs.
func InspectContext(ctx context.Context, home string) (returned Bundle, returnedReceipt Receipt, returnedErr error) {
	if err := ctx.Err(); err != nil {
		return Bundle{}, Receipt{}, err
	}
	canonical, err := installregistry.NormalizePath(home, "")
	if err != nil || canonical == filepath.Dir(canonical) {
		return Bundle{}, Receipt{}, errors.New("native home is redirected or unavailable")
	}
	store, err := safeio.Open(canonical)
	if err != nil {
		return Bundle{}, Receipt{}, fmt.Errorf("inspect open native home: %w", err)
	}
	i := &nativeInspection{store: store, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}}
	defer func() { returnedErr = errors.Join(returnedErr, i.close()) }()
	return inspectSelectedNativeContext(ctx, i, canonical)
}

// The caller owns i and its close policy. A Windows original writer can reuse
// the strict reader with its retained Store instead of selecting another root.
func inspectSelectedNativeContext(ctx context.Context, i *nativeInspection, canonical string) (Bundle, Receipt, error) {
	store := i.store
	if err := storeNotPending(store); err != nil {
		return Bundle{}, Receipt{}, fmt.Errorf("inspect pending state: %w", err)
	}
	for _, name := range []string{".", "releases"} {
		if _, err := i.privateMetadata(ctx, name, "directory", 0700); err != nil {
			return Bundle{}, Receipt{}, fmt.Errorf("inspect metadata %s: %w", name, err)
		}
	}
	raw, err := i.readPrivate(ctx, ReceiptPath, strictjson.MaxBytes, 0600)
	if err != nil {
		return Bundle{}, Receipt{}, fmt.Errorf("inspect receipt: %w", err)
	}
	receipt, err := DecodeReceipt(raw)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	if receipt.Format != ReceiptFormatV3 || receipt.Activation != StoreActivationWindowsCurrent {
		if _, err := i.privateMetadata(ctx, "bin", "directory", 0700); err != nil {
			return Bundle{}, Receipt{}, err
		}
	}
	if receipt.Format == ReceiptFormatV3 {
		return inspectStoreContext(ctx, i, receipt)
	}
	if receipt.HomeFingerprint != store.Fingerprint() || !validReleaseID(receipt.ReleaseID, receipt.ManifestSHA256) {
		return Bundle{}, Receipt{}, errors.New("native runtime receipt belongs to another home or source")
	}
	base := "releases/" + receipt.ReleaseID
	for _, name := range []string{base, base + "/bin"} {
		if _, err := i.privateMetadata(ctx, name, "directory", 0700); err != nil {
			return Bundle{}, Receipt{}, err
		}
	}
	manifest, err := i.readPrivate(ctx, base+"/manifest.json", strictjson.MaxBytes, 0600)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	if _, _, err := verifyManifest(manifest, receipt.ManifestSHA256); err != nil {
		return Bundle{}, Receipt{}, err
	}
	// The current-platform path is fixed; the sealed verifier checks the
	// declared platform/architecture instead of letting JSON choose a path.
	binary, err := i.readPrivate(ctx, base+"/"+binaryPath(runtime.GOOS), 64*1024*1024, 0700)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	bundle, err := verifyOwnedBundle(manifest, binary, receipt.ManifestSHA256, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	launcher, err := VerifyLauncherRelation(bundle, receipt)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	i.launcher = launcher
	if launcher.Kind == "symlink" {
		info, err := os.Lstat(filepath.Join(canonical, filepath.FromSlash(launcher.Path)))
		if err != nil || info.Mode()&os.ModeSymlink == 0 || !nativeLinkOwner(info) {
			return Bundle{}, Receipt{}, errors.New("native launcher link owner or kind is unsafe")
		}
		i.linkInfo = info
		target, err := store.ReadLink(launcher.Path)
		if err != nil || target != launcher.Target {
			return Bundle{}, Receipt{}, errors.New("native launcher relation is modified")
		}
	} else {
		copy, err := i.readPrivate(ctx, launcher.Path, 64*1024*1024, 0700)
		if err != nil {
			return Bundle{}, Receipt{}, err
		}
		if digest(copy) != bundle.BinaryFile.SHA256 || int64(len(copy)) != bundle.BinaryFile.Size {
			return Bundle{}, Receipt{}, errors.New("native executable copy differs from its sealed source")
		}
	}
	if err := i.inspectTree(ctx, receipt.ReleaseID, bundle.Manifest.OS); err != nil {
		return Bundle{}, Receipt{}, err
	}
	if err := i.check(ctx); err != nil {
		return Bundle{}, Receipt{}, err
	}
	return bundle, receipt, nil
}

func (i *nativeInspection) inspectTree(ctx context.Context, id, osName string) error {
	base := "releases/" + id
	allowed := map[string]string{ReceiptPath: "file", "bin": "directory", i.launcher.Path: "file", "releases": "directory", base: "directory", base + "/bin": "directory", base + "/" + binaryPath(osName): "file", base + "/manifest.json": "file"}
	if osName == "windows" {
		// This fixed private publication control file attests earlier file
		// barriers only. Static resource inspection never treats its contents
		// as executable/source authority or as a whole-home ownership claim.
		allowed[safeio.PrivateRuntimePreparedPath] = "file"
	}
	if i.launcher.Kind == "symlink" {
		allowed[i.launcher.Path] = "link"
	}
	count := 0
	var walk func(string) error
	walk = func(directory string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var entries []fs.DirEntry
		var err error
		remaining := inspectEntryLimit - count
		if directory == "." {
			entries, err = i.store.ReadRootDirBounded(ctx, remaining)
		} else {
			entries, err = i.store.ReadDirBounded(ctx, directory, remaining)
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			count++
			if count > inspectEntryLimit {
				return errors.New("native home inventory exceeds its bounded entry limit")
			}
			name := entry.Name()
			if directory != "." {
				name = directory + "/" + name
			}
			if directory == "releases" && i.copyResumeRelease != "" && entry.Name() == i.copyResumeRelease {
				continue
			}
			auxDir, auxMode, aux := auxiliaryEntryPath(name, entry.IsDir())
			kind, known := allowed[name]
			if !known && !aux {
				return fmt.Errorf("native home contains foreign entry %s; preserve it before maintenance", name)
			}
			if kind == "link" {
				if entry.Type()&os.ModeSymlink == 0 {
					return errors.New("native launcher link type changed")
				}
				continue
			}
			actual, err := i.store.EntryKind(name)
			if err != nil {
				return err
			}
			isDir := actual.IsDir()
			if known && isDir != (kind == "directory") || aux && isDir != auxDir {
				return errors.New("native home entry has an unexpected kind")
			}
			if osName == "windows" && name == safeio.PrivateRuntimePreparedPath {
				if _, err := i.privateMetadata(ctx, name, "file", 0600); err != nil {
					return err
				}
			}
			if aux {
				version, err := i.store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
				if err != nil {
					return err
				}
				facts, factsErr := version.Facts()
				checkErr := version.Check(ctx, i.store, name)
				closeErr := version.Close()
				if factsErr != nil || checkErr != nil || closeErr != nil || !facts.OwnerVerified || !exactNativeMode(facts.Mode, auxMode) {
					return errors.New("native auxiliary inventory owner, kind or private permissions are unsafe")
				}
			}
			if isDir {
				if err := walk(name); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(".")
}

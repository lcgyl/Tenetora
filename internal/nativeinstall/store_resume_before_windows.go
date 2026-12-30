package nativeinstall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io/fs"
)

type WindowsCopyInstalled struct {
	Version, ManifestSHA256, SourceSHA256, BinarySHA256 string
}
type WindowsCopyBeforeResume struct {
	Prepared  *safeio.WindowsPreparedPublication
	Before    safeio.WindowsStoreBeforePublication
	Receipt   Receipt
	Installed WindowsCopyInstalled
	Release   safeio.WindowsImmutableReleaseProof
}
type windowsCopyBeforeResumeKey struct{}

func closeBorrowedNativeInspection(i *nativeInspection) error {
	err := closeReleaseInputs(i)
	for _, close := range i.extraCloses {
		err = errors.Join(err, close())
	}
	return err
}

func inspectBorrowedNativeContext(ctx context.Context, s *safeio.Store) (installed Bundle, receipt Receipt, returned error) {
	i := &nativeInspection{store: s, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}}
	defer func() { returned = errors.Join(returned, closeBorrowedNativeInspection(i)) }()
	return inspectSelectedNativeContext(ctx, i, s.Path())
}

func copyInstalledIdentity(b Bundle) WindowsCopyInstalled {
	return WindowsCopyInstalled{b.Manifest.Version, b.ManifestSHA256, b.Manifest.SourceSHA256, b.BinaryFile.SHA256}
}

// Full pre-native observation uses the issued Before and the strict native
// tree reader. It performs no lock acquisition, creation, recovery or flush.
func CheckWindowsCopyBefore(ctx context.Context, home string, original WindowsCopyBeforeResume) (returned error) {
	if original.Release.Format != "" {
		return safeio.ErrChanged
	}
	s, err := safeio.OpenInput(home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, s.Close()) }()
	check := func() error {
		return errors.Join(s.CheckWindowsStoreBeforeWithPrepared(ctx, original.Before, original.Prepared), s.CheckWindowsBeforeReleaseInventory(ctx, original.Before, nil))
	}
	if err := check(); err != nil {
		return err
	}
	b, r, err := inspectBorrowedNativeContext(ctx, s)
	if err != nil {
		return err
	}
	if copyInstalledIdentity(b) != original.Installed || r != original.Receipt {
		return safeio.ErrChanged
	}
	return check()
}

// The original writer owns every borrowed resource. Only the actual producer's
// latest checkpoint may extend the original immutable inventory before Issue.
func CheckWindowsCopyOriginalInventory(ctx context.Context, original WindowsStoreOriginal, extra *safeio.WindowsImmutableReleaseProof) error {
	check := func() error {
		return errors.Join(original.Controller.CheckBeforeWithPrepared(ctx, original.Before, original.Prepared), original.Store.CheckWindowsBeforeReleaseInventory(ctx, original.Before, extra))
	}
	if err := check(); err != nil {
		return err
	}
	var b Bundle
	var r Receipt
	var err error
	if extra == nil {
		b, r, err = inspectBorrowedNativeContext(ctx, original.Store)
	} else {
		b, r, err = inspectWindowsCopyResumeBefore(ctx, original.Store, original.Controller, WindowsCopyBeforeResume{Before: original.Before, Prepared: original.Prepared, Receipt: original.Receipt, Installed: copyInstalledIdentity(original.Installed), Release: *extra}, original.Desired)
	}
	if err != nil {
		return err
	}
	if copyInstalledIdentity(b) != copyInstalledIdentity(original.Installed) || r != original.Receipt {
		return safeio.ErrChanged
	}
	return check()
}

func CheckWindowsCopyProposalInventory(ctx context.Context, original WindowsStoreOriginal, extra *safeio.WindowsImmutableReleaseProof, p safeio.WindowsStoreTransactionPublication, raw []byte) (returned error) {
	paths, err := safeio.WindowsStoreTransactionInventoryPaths(p, raw)
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		return errors.Join(original.Controller.CheckBeforeWithPrepared(ctx, original.Before, original.Prepared), original.Store.CheckWindowsBeforeReleaseInventory(ctx, original.Before, extra), original.Controller.CheckWindowsStoreOriginalProposal(ctx, p, raw))
	}
	return checkWindowsCopyProposalTree(ctx, original.Store, original.Receipt, original.Desired.Manifest.Version, extra, paths, check, func(ctx context.Context, limit int) ([]fs.DirEntry, error) {
		return original.Controller.ReadWindowsStoreOriginalProposalControl(ctx, p, raw, limit)
	})
}

func CheckWindowsCopyRecordedProposalInventory(ctx context.Context, store *safeio.Store, before safeio.WindowsStoreBeforePublication, receipt Receipt, version string, extra *safeio.WindowsImmutableReleaseProof, p safeio.WindowsStoreTransactionPublication, raw []byte) error {
	paths, err := safeio.WindowsStoreTransactionInventoryPaths(p, raw)
	if err != nil {
		return err
	}
	check := func(ctx context.Context) error {
		return errors.Join(store.CheckWindowsBeforeReleaseInventory(ctx, before, extra), store.CheckWindowsStoreRecordedProposal(ctx, p, raw))
	}
	return checkWindowsCopyProposalTree(ctx, store, receipt, version, extra, paths, check, func(ctx context.Context, limit int) ([]fs.DirEntry, error) {
		return store.ReadWindowsStoreRecordedProposalControl(ctx, p, raw, limit)
	})
}

func checkWindowsCopyProposalTree(ctx context.Context, store *safeio.Store, receipt Receipt, version string, extra *safeio.WindowsImmutableReleaseProof, paths []string, check func(context.Context) error, readControl func(context.Context, int) ([]fs.DirEntry, error)) (returned error) {
	if err := check(ctx); err != nil {
		return err
	}
	i := &nativeInspection{store: store, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}, storeV3: true, proposalCheck: check, proposalPaths: append([]string(nil), paths...), extraChecks: []func(context.Context) error{check}}
	i.proposalControlRead = func(ctx context.Context, limit int) ([]fs.DirEntry, error) {
		if err := check(ctx); err != nil {
			return nil, err
		}
		entries, err := readControl(ctx, limit)
		if err != nil {
			return nil, err
		}
		if err := check(ctx); err != nil {
			return nil, err
		}
		return entries, nil
	}
	defer func() { returned = errors.Join(returned, closeBorrowedNativeInspection(i)) }()
	if extra != nil {
		i.copyResumeRelease = extra.ReleaseID
	}
	for _, name := range []string{".", "bin", "releases"} {
		if _, err := i.privateMetadata(ctx, name, "directory", 0700); err != nil {
			return err
		}
	}
	member := StoredRelease{}
	if extra != nil {
		member = StoredRelease{ID: extra.ReleaseID, Version: version}
	}
	releases, err := readStoreReleases(ctx, store, member)
	if err != nil {
		return err
	}
	if err := inspectStoreTree(ctx, i, receipt, releases); err != nil {
		return err
	}
	return errors.Join(i.check(ctx), check(ctx))
}

// Only the original outer journal supplies this pre-native creation prefix.
// The same writer selects, locks and authenticates its original Before again.
func ResumeWindowsCopyBefore(ctx context.Context, source, home, expected string, keepCurrent bool, original WindowsCopyBeforeResume) (Result, error) {
	h, ok := ctx.Value(windowsStoreOwnerKey{}).(WindowsStoreOwnerHooks)
	if !ok || h.Observe == nil || h.Bind == nil || h.Publish == nil || ctx.Value(windowsCopyBeforeResumeKey{}) != nil {
		return Result{}, safeio.ErrChanged
	}
	original.Release.Nodes = append(original.Release.Nodes[:0:0], original.Release.Nodes...)
	original.Release.Security = append([]string(nil), original.Release.Security...)
	ctx = context.WithValue(ctx, windowsCopyBeforeResumeKey{}, original)
	return installStoreWindowsWithPolicy(ctx, source, home, expected, nil, nil, keepCurrent)
}

func checkWindowsCopyResumeSelection(ctx context.Context, s *safeio.Store, previous *safeio.WindowsReleaseStorePrevious, original WindowsCopyBeforeResume, desired Bundle) error {
	p := original.Before
	if p.Format != "tenetora-windows-copy-before-v3" || p.Home != s.Fingerprint() || original.Release.Home != p.Home || original.Release.HomeID != p.Directories[0].ID || original.Release.ReleaseID != releaseID(desired) || original.Release.ManifestSHA256 != desired.ManifestSHA256 || original.Receipt.ReleaseID == releaseID(desired) {
		return safeio.ErrChanged
	}
	for n, name := range []string{".", "state", "state/go-v1", "state/go-v1/release-store"} {
		if p.Directories[n].Path != name {
			return safeio.ErrChanged
		}
		m, err := s.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if err != nil {
			return err
		}
		facts, err := m.Facts()
		err = errors.Join(err, m.Check(ctx, s, name), m.Close())
		if err != nil || facts.Kind != "directory" || facts.NativeID != p.Directories[n].ID {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	m, err := s.SelectMetadata(ctx, StoreLockPath, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	facts, err := m.Facts()
	err = errors.Join(err, m.Check(ctx, s, StoreLockPath), m.Close())
	if err != nil || facts.Kind != "file" || facts.NativeID != p.LockID {
		return errors.Join(safeio.ErrChanged, err)
	}
	image := safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(desired), ManifestSHA256: desired.ManifestSHA256, Binary: desired.Binary, Manifest: desired.ManifestBytes}
	return errors.Join(previous.Check(ctx), s.CheckWindowsImmutableReleasePrefix(ctx, image, original.Release))
}

// This inspection borrows the SAME Store and lock-owning controller. It skips
// only one authenticated release prefix and checks that prefix around the walk.
func inspectWindowsCopyResumeBefore(ctx context.Context, s *safeio.Store, controller *safeio.WindowsReleaseStoreController, original WindowsCopyBeforeResume, desired Bundle) (installed Bundle, receipt Receipt, returned error) {
	stage := "before"
	defer func() {
		if returned != nil {
			returned = fmt.Errorf("original copy resume %s: %w", stage, returned)
		}
	}()
	image := safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(desired), ManifestSHA256: desired.ManifestSHA256, Binary: desired.Binary, Manifest: desired.ManifestBytes}
	check := func(ctx context.Context) error {
		if err := controller.CheckBeforeWithPrepared(ctx, original.Before, original.Prepared); err != nil {
			return fmt.Errorf("original copy Before: %w", err)
		}
		if err := s.CheckWindowsImmutableReleasePrefix(ctx, image, original.Release); err != nil {
			return fmt.Errorf("original immutable prefix: %w", err)
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return installed, receipt, err
	}
	i := &nativeInspection{store: s, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}, storeV3: original.Receipt.Format == ReceiptFormatV3, copyResumeRelease: original.Release.ReleaseID, extraChecks: []func(context.Context) error{check}}
	defer func() {
		returned = errors.Join(returned, closeReleaseInputs(i))
		for _, close := range i.extraCloses {
			returned = errors.Join(returned, close())
		}
	}()
	stage = "private-directories"
	for _, name := range []string{".", "releases", "bin"} {
		if _, err := i.privateMetadata(ctx, name, "directory", 0700); err != nil {
			return installed, receipt, err
		}
	}
	stage = "receipt"
	raw, err := i.readPrivate(ctx, ReceiptPath, strictjson.MaxBytes, 0600)
	if err != nil {
		return installed, receipt, err
	}
	receipt, err = DecodeReceipt(raw)
	if err != nil || receipt.HomeFingerprint != s.Fingerprint() {
		return installed, receipt, errors.Join(safeio.ErrChanged, err)
	}
	stage = "current"
	switch receipt.Format {
	case ReceiptFormatV3:
		if receipt.Activation != StoreActivationWindows {
			return installed, receipt, safeio.ErrChanged
		}
		pointer, err := readStoreCurrent(ctx, i, receipt)
		if err != nil {
			return installed, receipt, err
		}
		receipt.ReleaseID, receipt.ManifestSHA256 = pointer.ReleaseID, pointer.ManifestSHA256
	case ReceiptFormatV2:
	default:
		return installed, receipt, safeio.ErrChanged
	}
	stage = "installed-bundle"
	installed, err = selectStoredRelease(ctx, i, receipt.ReleaseID)
	if err != nil {
		return installed, receipt, err
	}
	actual := WindowsCopyInstalled{installed.Manifest.Version, installed.ManifestSHA256, installed.Manifest.SourceSHA256, installed.BinaryFile.SHA256}
	stage = "installed-identity"
	if actual != original.Installed {
		return installed, receipt, safeio.ErrChanged
	}
	stage = "launcher-receipt"
	receipt.Launcher, err = VerifyLauncherRelation(installed, receipt)
	if err != nil || receipt != original.Receipt {
		return installed, receipt, errors.Join(safeio.ErrChanged, err)
	}
	stage = "activation"
	if receipt.Format == ReceiptFormatV3 {
		if err := inspectStoreActivation(ctx, i, installed, receipt); err != nil {
			return installed, receipt, err
		}
	} else {
		i.launcher = receipt.Launcher
		binary, err := i.readPrivate(ctx, "bin/tenetora.exe", 64*1024*1024, 0700)
		if err != nil || !bytes.Equal(binary, installed.Binary) {
			return installed, receipt, errors.Join(safeio.ErrChanged, err)
		}
	}
	stage = "release-members"
	releases, err := readStoreReleases(ctx, s, StoredRelease{ID: releaseID(desired), Version: desired.Manifest.Version})
	if err != nil {
		return installed, receipt, err
	}
	found := false
	for _, release := range releases {
		found = found || release.ID == releaseID(desired)
	}
	if !found || len(releases) > StoreReleaseLimit {
		return installed, receipt, safeio.ErrChanged
	}
	if err := checkImmutableVersion(releases, desired); err != nil {
		return installed, receipt, err
	}
	stage = "inventory"
	if receipt.Format == ReceiptFormatV3 {
		err = inspectStoreTree(ctx, i, receipt, releases)
	} else {
		err = i.inspectTree(ctx, receipt.ReleaseID, "windows")
	}
	if err != nil {
		return installed, receipt, err
	}
	stage = "final-check"
	return installed, receipt, errors.Join(i.check(ctx), check(ctx))
}

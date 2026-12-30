package nativeinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var ErrStorePending = errors.New("native release store has a pending transaction; repeat the same explicit setup to recover")

func storePointer(id string) (StoreCurrent, error) {
	if len(id) <= 65 {
		return StoreCurrent{}, errors.New("native current locator is invalid")
	}
	p := StoreCurrent{StoreCurrentFormat, id, id[len(id)-64:]}
	raw, err := EncodeStoreCurrent(p)
	if err != nil {
		return StoreCurrent{}, err
	}
	return DecodeStoreCurrent(raw)
}

// ResolveStoreReceipt resolves only the current locator for a v3 receipt. It is
// not a substitute for InspectContext's complete image/alias/inventory checks.
// The exact receipt bytes, current and namespace are selected before returning.
func ResolveStoreReceipt(ctx context.Context, home string, receipt Receipt) (returned Receipt, returnedErr error) {
	if receipt.Format != ReceiptFormatV3 {
		return receipt, nil
	}
	s, err := safeio.OpenInput(home)
	if err != nil {
		return Receipt{}, err
	}
	i := &nativeInspection{store: s, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}, storeV3: true}
	defer func() { returnedErr = errors.Join(returnedErr, i.close()) }()
	if receipt.HomeFingerprint != s.Fingerprint() {
		return Receipt{}, errors.New("native store receipt belongs to another home")
	}
	raw, err := i.readPrivate(ctx, ReceiptPath, strictjson.MaxBytes, 0600)
	if err != nil {
		return Receipt{}, err
	}
	actual, err := DecodeReceipt(raw)
	if err != nil || actual.Format != ReceiptFormatV3 || actual.HomeFingerprint != receipt.HomeFingerprint || actual.Activation != receipt.Activation {
		return Receipt{}, errors.New("native store receipt changed")
	}
	if err := storeNotPending(s); err != nil {
		return Receipt{}, err
	}
	p, err := readStoreCurrent(ctx, i, receipt)
	if err != nil {
		return Receipt{}, err
	}
	receipt.ReleaseID, receipt.ManifestSHA256 = p.ReleaseID, p.ManifestSHA256
	if err := i.check(ctx); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}
func storeNotPending(s *safeio.Store) error {
	_, err := s.EntryKind(StoreTransactionPath)
	if err == nil {
		return ErrStorePending
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func inspectStoreContext(ctx context.Context, i *nativeInspection, receipt Receipt) (Bundle, Receipt, error) {
	i.storeV3 = true
	if receipt.HomeFingerprint != i.store.Fingerprint() {
		return Bundle{}, Receipt{}, errors.New("native store receipt belongs to another home")
	}
	if err := storeNotPending(i.store); err != nil {
		return Bundle{}, Receipt{}, err
	}
	p, err := readStoreCurrent(ctx, i, receipt)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	receipt.ReleaseID, receipt.ManifestSHA256 = p.ReleaseID, p.ManifestSHA256
	bundle, err := selectStoredRelease(ctx, i, p.ReleaseID)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	receipt.Launcher, err = VerifyLauncherRelation(bundle, receipt)
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	if err := inspectStoreActivation(ctx, i, bundle, receipt); err != nil {
		return Bundle{}, Receipt{}, err
	}
	releases, err := readStoreReleases(ctx, i.store, StoredRelease{ID: p.ReleaseID, Version: bundle.Manifest.Version})
	if err != nil {
		return Bundle{}, Receipt{}, err
	}
	found := false
	for _, b := range releases {
		found = found || b.ID == p.ReleaseID
	}
	if !found {
		return Bundle{}, Receipt{}, errors.New("native current is absent from the verified release store")
	}
	if err := inspectStoreTree(ctx, i, receipt, releases); err != nil {
		return Bundle{}, Receipt{}, err
	}
	if err := i.check(ctx); err != nil {
		return Bundle{}, Receipt{}, err
	}
	if err := storeNotPending(i.store); err != nil {
		return Bundle{}, Receipt{}, err
	}
	return bundle, receipt, nil
}

func closeReleaseInputs(i *nativeInspection) error {
	var err error
	for _, v := range i.inputs {
		err = errors.Join(err, v.Close())
	}
	for _, v := range i.metadata {
		err = errors.Join(err, v.Close())
	}
	return err
}
func readStoredRelease(ctx context.Context, s *safeio.Store, id string) (returned Bundle, returnedErr error) {
	i := &nativeInspection{store: s, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}}
	defer func() { returnedErr = errors.Join(returnedErr, closeReleaseInputs(i)) }()
	return selectStoredRelease(ctx, i, id)
}
func selectStoredRelease(ctx context.Context, i *nativeInspection, id string) (Bundle, error) {
	s := i.store
	p, err := storePointer(id)
	if err != nil {
		return Bundle{}, err
	}
	base := "releases/" + id
	for _, name := range []string{".", "releases", base, base + "/bin"} {
		if _, err := i.privateMetadata(ctx, name, "directory", 0700); err != nil {
			return Bundle{}, err
		}
	}
	raw, err := i.readPrivate(ctx, base+"/manifest.json", strictjson.MaxBytes, 0600)
	if err != nil {
		return Bundle{}, err
	}
	binary, err := i.readPrivate(ctx, base+"/"+binaryPath(runtime.GOOS), 64*1024*1024, 0700)
	if err != nil {
		return Bundle{}, err
	}
	b, err := verifyOwnedBundle(raw, binary, p.ManifestSHA256, runtime.GOOS, runtime.GOARCH)
	if err != nil || releaseID(b) != id {
		return Bundle{}, errors.Join(errors.New("stored release does not match its immutable locator"), err)
	}
	for _, item := range []struct {
		dir   string
		names []string
	}{{base, []string{"bin", "manifest.json"}}, {base + "/bin", []string{filepath.Base(binaryPath(runtime.GOOS))}}} {
		entries, err := s.ReadDirBounded(ctx, item.dir, len(item.names))
		if err != nil || len(entries) != len(item.names) {
			return Bundle{}, errors.Join(errors.New("stored release inventory is incomplete or contains foreign entries"), err)
		}
		for n, e := range entries {
			if e.Name() != item.names[n] {
				return Bundle{}, errors.New("stored release inventory differs from exact native image")
			}
		}
	}
	if err := i.check(ctx); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

// The optional current member belongs to a caller's retained native
// inspection. Its original inputs must still pass the caller's final check.
// releaseStagePrefix mirrors the Windows release store's in-progress
// staging directory names, which the store preserves for its own recovery
// and never exposes as immutable releases.
const releaseStagePrefix = ".tenetora-release-stage-"

// releaseStageRecordPrefix mirrors the per-stage creation proof the store writes
// beside a stage. It is store-owned recovery bookkeeping, never a release.
const releaseStageRecordPrefix = ".tenetora-release-stage-record-"

func readStoreReleases(ctx context.Context, s *safeio.Store, current StoredRelease) ([]StoredRelease, error) {
	entries, err := s.ReadDirBounded(ctx, "releases", StoreReleaseLimit)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("native release store is empty")
	}
	releases := make([]StoredRelease, 0, len(entries))
	versions := map[string]string{}
	for _, e := range entries {
		// A preserved in-progress staging directory, and the creation proof
		// written beside it, are not releases. The release store keeps them for
		// its own recovery; inspection must not read them through the immutable
		// release contract.
		if strings.HasPrefix(e.Name(), releaseStagePrefix) || strings.HasPrefix(e.Name(), releaseStageRecordPrefix) {
			continue
		}
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			return nil, errors.New("native release store contains foreign entry")
		}
		release := current
		if e.Name() != current.ID {
			b, err := readStoredRelease(ctx, s, e.Name())
			if err != nil {
				return nil, err
			}
			release = StoredRelease{ID: releaseID(b), Version: b.Manifest.Version}
		}
		if prior := versions[release.Version]; prior != "" && prior != release.ID {
			return nil, errors.New("native release store has conflicting sources for one immutable version")
		}
		versions[release.Version] = release.ID
		releases = append(releases, release)
	}
	return releases, nil
}
func checkImmutableVersion(releases []StoredRelease, bundle Bundle) error {
	for _, b := range releases {
		if b.Version == bundle.Manifest.Version && b.ID != releaseID(bundle) {
			return errors.New("native version is immutable and already contains different content or source")
		}
	}
	return nil
}

func inspectStoreTree(ctx context.Context, i *nativeInspection, r Receipt, releases []StoredRelease) error {
	allowed := map[string]string{ReceiptPath: "file", "bin": "directory", binaryPath(runtime.GOOS): "file", "releases": "directory", "current": "link", "source": "link"}
	if runtime.GOOS == "windows" {
		allowed["current"] = "file"
		allowed["source"] = "file"
		allowed[safeio.PrivateRuntimePreparedPath] = "file"
	} else {
		allowed["bin/tenetora"] = "link"
	}
	if r.Activation == StoreActivationWindowsCurrent {
		allowed["bin"] = "link"
		allowed["current"] = "link"
		allowed["source"] = "link"
		delete(allowed, "bin/tenetora.exe")
		delete(allowed, safeio.PrivateRuntimePreparedPath)
	}
	for _, b := range releases {
		base := "releases/" + b.ID
		allowed[base] = "directory"
		allowed[base+"/bin"] = "directory"
		allowed[base+"/manifest.json"] = "file"
		allowed[base+"/"+binaryPath(runtime.GOOS)] = "file"
	}
	// A preserved in-progress staging directory belongs to the release store's
	// own recovery; it is a known participant of the home tree and must not
	// read as a foreign entry during recovery inspection.
	stageEntries, stageErr := i.store.ReadDirBounded(ctx, "releases", inspectEntryLimit)
	if stageErr != nil {
		return stageErr
	}
	for _, e := range stageEntries {
		if strings.HasPrefix(e.Name(), releaseStagePrefix) {
			allowed["releases/"+e.Name()] = "directory"
		}
	}
	if err := storeReferencedInventory(ctx, i, allowed); err != nil {
		return err
	}
	count := 0
	var walk func(string) error
	walk = func(dir string) error {
		var entries []fs.DirEntry
		var err error
		proposalControl := i.proposalControlRead != nil && dir == "state/go-v1/release-store"
		if proposalControl {
			entries, err = i.proposalControlRead(ctx, inspectEntryLimit-count)
		} else if dir == "." {
			entries, err = i.store.ReadRootDirBounded(ctx, inspectEntryLimit-count)
		} else {
			entries, err = i.store.ReadDirBounded(ctx, dir, inspectEntryLimit-count)
		}
		if err != nil {
			return err
		}
		for _, e := range entries {
			count++
			name := e.Name()
			if dir != "." {
				name = dir + "/" + name
			}
			// The preserved in-progress staging subtree is owned by the release
			// store's own recovery; its contents are opaque to this inspection.
			if dir == "releases" && strings.HasPrefix(e.Name(), releaseStagePrefix) {
				continue
			}
			if dir == "releases" && i.copyResumeRelease != "" && e.Name() == i.copyResumeRelease {
				continue
			}
			kind, known := allowed[name]
			if proposalControl {
				if !known || kind != "file" || !e.Type().IsRegular() {
					return errors.New("native proposal control inventory changed")
				}
				continue
			}
			ad, am, aux := auxiliaryEntryPath(name, e.IsDir())
			if !known && !aux {
				return errors.New("native store contains a foreign or unreferenced entry: " + name)
			}
			if kind == "link" {
				if r.Activation == StoreActivationWindowsCurrent {
					// Junction presentation bits do not establish their native kind. Only
					// exact registered original reparse proofs admit these directory entries.
					if _, proven := i.storeTargets[name]; !proven {
						return errors.New("native current entry has no original proof")
					}
				} else if e.Type()&fs.ModeSymlink == 0 {
					return errors.New("native store pointer kind changed")
				}
				continue
			}
			mode, err := i.store.EntryKind(name)
			if err != nil {
				return err
			}
			if known && mode.IsDir() != (kind == "directory") || aux && mode.IsDir() != ad {
				return errors.New("native store inventory kind changed")
			}
			if aux {
				m, err := i.store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
				if err != nil {
					return err
				}
				facts, fe := m.Facts()
				ce := m.Check(ctx, i.store, name)
				closeErr := m.Close()
				if fe != nil || ce != nil || closeErr != nil || !facts.OwnerVerified || !exactNativeMode(facts.Mode, am) {
					return errors.New("native store auxiliary inventory is unsafe")
				}
			}
			if mode.IsDir() {
				if err := walk(name); err != nil {
					return err
				}
			}
		}
		return ctx.Err()
	}
	return walk(".")
}

func storeReceiptFor(homeFingerprint, activation string) Receipt {
	return Receipt{Format: ReceiptFormatV3, HomeFingerprint: homeFingerprint, Activation: activation}
}
func releaseVersionFromID(id string) string {
	if len(id) <= 65 {
		return ""
	}
	return strings.TrimSuffix(id, "-"+id[len(id)-64:])
}

// StoreSelection retains the original active bytes, control state and exact
// alias inodes for an ownership consumer. Serialization cannot reconstruct it.
// It grants no mutation or recursive home ownership.
type StoreSelection struct {
	Bundle     Bundle
	Receipt    Receipt
	Links      map[string]string
	Regulars   []string
	releases   []StoredRelease
	inspection *nativeInspection
}

// StoredRelease describes a release that passed the native image checks.
// It does not authorize a subsequent mutation of its directory.
type StoredRelease struct {
	ID      string
	Version string
}

func (s *StoreSelection) SelectedReleases(ctx context.Context) ([]StoredRelease, error) {
	if err := s.Check(ctx); err != nil {
		return nil, err
	}
	return append([]StoredRelease(nil), s.releases...), nil
}

// ReadReleaseInventory establishes the current locator and its release cohort
// together. Callers use this read-only observation for maintenance previews.
func ReadReleaseInventory(ctx context.Context, home string) (current string, releases []StoredRelease, err error) {
	selected, err := SelectStore(ctx, home)
	if err != nil {
		return "", nil, err
	}
	defer func() {
		if closeErr := selected.Close(); closeErr != nil {
			current, releases, err = "", nil, errors.Join(err, closeErr)
		}
	}()
	return selected.Receipt.ReleaseID, selected.releases, nil
}

// SelectRuntimeLinkRetirements consumes the original verified native links,
// including auxiliary aliases that are part of the store's retained proofs.
// A matching name or target alone cannot enter the removal plan.
func (s *StoreSelection) SelectRuntimeLinkRetirements(ctx context.Context) ([]safeio.RuntimeLinkRetirement, error) {
	if err := s.Check(ctx); err != nil {
		return nil, err
	}
	i := s.inspection
	var names []string
	for name := range i.storeTargets {
		names = append(names, name)
	}
	slices.Sort(names)
	result := make([]safeio.RuntimeLinkRetirement, 0, len(names))
	for _, name := range names {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, err
		}
		item, err := i.store.SelectRuntimeLinkRetirement(ctx, name, i.storeTargets[name], ".tenetora-write-"+hex.EncodeToString(nonce[:]), i.storeLinks[name])
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, s.Check(ctx)
}

func (s *StoreSelection) Check(ctx context.Context) error {
	if s == nil || s.inspection == nil {
		return errors.New("closed native store selection")
	}
	if err := storeNotPending(s.inspection.store); err != nil {
		return err
	}
	return s.inspection.check(ctx)
}
func (s *StoreSelection) Close() error {
	if s == nil || s.inspection == nil {
		return nil
	}
	i := s.inspection
	s.inspection = nil
	return i.close()
}
func SelectStore(ctx context.Context, home string) (returned *StoreSelection, returnedErr error) {
	store, err := safeio.OpenInput(home)
	if err != nil {
		return nil, err
	}
	i := &nativeInspection{store: store, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}, storeV3: true}
	keep := false
	defer func() {
		if !keep {
			if closeErr := i.close(); closeErr != nil {
				returnedErr = storeSelectionCloseResult(returnedErr, closeErr)
			}
		}
	}()
	for _, p := range []string{"."} {
		if _, err := i.privateMetadata(ctx, p, "directory", 0700); err != nil {
			return nil, err
		}
	}
	raw, err := i.readPrivate(ctx, ReceiptPath, strictjson.MaxBytes, 0600)
	if err != nil {
		return nil, err
	}
	r, err := DecodeReceipt(raw)
	if err != nil {
		return nil, err
	}
	if r.HomeFingerprint != store.Fingerprint() {
		return nil, errors.New("native store receipt belongs to another home")
	}
	if err := storeNotPending(store); err != nil {
		return nil, err
	}
	if r.Format != ReceiptFormatV3 {
		return nil, ErrNotStore
	}
	for _, p := range []string{"bin", "releases"} {
		if p == "bin" && r.Activation == StoreActivationWindowsCurrent {
			continue
		}
		if _, err := i.privateMetadata(ctx, p, "directory", 0700); err != nil {
			return nil, err
		}
	}
	p, err := readStoreCurrent(ctx, i, r)
	if err != nil {
		return nil, err
	}
	r.ReleaseID, r.ManifestSHA256 = p.ReleaseID, p.ManifestSHA256
	b, err := selectStoredRelease(ctx, i, p.ReleaseID)
	if err != nil {
		return nil, err
	}
	r.Launcher, err = VerifyLauncherRelation(b, r)
	if err != nil {
		return nil, err
	}
	if err := inspectStoreActivation(ctx, i, b, r); err != nil {
		return nil, err
	}
	releases, err := readStoreReleases(ctx, store, StoredRelease{ID: p.ReleaseID, Version: b.Manifest.Version})
	if err != nil {
		return nil, err
	}
	if err := storeReferencedInventory(ctx, i, map[string]string{}); err != nil {
		return nil, err
	}
	if err := i.check(ctx); err != nil {
		return nil, err
	}
	if err := storeNotPending(store); err != nil {
		return nil, err
	}
	links := map[string]string{}
	for name, target := range i.storeTargets {
		links[name] = target
	}
	regulars := make([]string, 0, len(i.storeRegulars))
	for name := range i.storeRegulars {
		regulars = append(regulars, name)
	}
	slices.Sort(regulars)
	keep = true
	return &StoreSelection{Bundle: b, Receipt: r, Links: links, Regulars: regulars, releases: releases, inspection: i}, nil
}

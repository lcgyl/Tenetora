//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func CheckMachineActivationOrigin(ctx context.Context, home, beforeManifest, desiredManifest string) (returned error) {
	if !digestPattern.MatchString(beforeManifest) || !digestPattern.MatchString(desiredManifest) {
		return safeio.ErrChanged
	}
	// Origin qualification needs the retained execution set, aliases and store
	// journal. Other domains can have pending files under state; walking those
	// files here would prevent their original machine request from recovering.
	selected, err := SelectStore(ctx, home)
	if err == nil {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		if selected.Receipt.ManifestSHA256 != beforeManifest && selected.Receipt.ManifestSHA256 != desiredManifest {
			return safeio.ErrChanged
		}
		return selected.Check(ctx)
	}
	if !errors.Is(err, ErrStorePending) {
		return err
	}
	store, err := safeio.Open(home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	current, err := windowsCurrentHome(ctx, home)
	if err != nil {
		return err
	}
	if current {
		return checkWindowsCurrentMachineOrigin(ctx, store, beforeManifest, desiredManifest)
	}
	path, old, target, err := store.WindowsStorePendingOrigin(ctx)
	if err != nil || target != desiredManifest {
		return errors.Join(safeio.ErrChanged, err)
	}
	observed := ""
	switch path {
	case "current":
		pointer, err := DecodeStoreCurrent(old)
		if err != nil {
			return err
		}
		observed = pointer.ManifestSHA256
	case ReceiptPath:
		receipt, err := DecodeReceipt(old)
		if err != nil || receipt.HomeFingerprint != store.Fingerprint() {
			return errors.Join(safeio.ErrChanged, err)
		}
		observed = receipt.ManifestSHA256
	}
	if observed != beforeManifest {
		return safeio.ErrChanged
	}
	return nil
}

// The original journal owns the transitional namespace. In particular the
// committed current may already be at the next pointer's recorded capture;
// a public pathname or two matching digests alone cannot prove its origin.
func checkWindowsCurrentMachineOrigin(ctx context.Context, store *safeio.Store, beforeManifest, desiredManifest string) (returned error) {
	i := &nativeInspection{store: store, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}, storeV3: true}
	// The caller owns store. Release only the original selections added here.
	defer func() {
		returned = errors.Join(returned, closeReleaseInputs(i))
		for _, close := range i.extraCloses {
			returned = errors.Join(returned, close())
		}
	}()
	raw, err := i.readPrivate(ctx, ReceiptPath, strictjson.MaxBytes, 0600)
	if err != nil {
		return err
	}
	receipt, err := DecodeReceipt(raw)
	if err != nil || receipt.Format != ReceiptFormatV3 || receipt.Activation != StoreActivationWindowsCurrent || receipt.HomeFingerprint != store.Fingerprint() {
		return errors.Join(safeio.ErrChanged, err)
	}
	selected, err := i.loadWindowsCurrentSnapshot(ctx)
	if err != nil {
		return err
	}
	state := selected.state
	if err := checkWindowsCurrentCommittedState(state); err != nil {
		return err
	}
	if state.Pending == nil || state.Descriptor == nil || state.Receipt == nil || state.Descriptor.Path != StoreStatePath || state.Receipt.Path != ReceiptPath || state.Descriptor.Root != store.Fingerprint() || state.Receipt.Root != store.Fingerprint() || state.Descriptor.Mode != 0600 || state.Receipt.Mode != 0600 {
		return safeio.ErrChanged
	}
	if state.Current.Root != store.Fingerprint() || state.Current.ParentID != state.RootID || state.Source.TargetRoot != "current" || state.Bin.TargetRoot != "current/bin" || state.Source.TargetID != state.RootID || state.Bin.TargetID != state.RootID {
		return safeio.ErrChanged
	}
	before, err := storePointer(strings.TrimPrefix(state.Current.TargetRoot, "releases/"))
	if err != nil || before.ManifestSHA256 != beforeManifest {
		return errors.Join(safeio.ErrChanged, err)
	}
	matched := 0
	for _, proof := range state.Releases {
		if proof.ReleaseID == before.ReleaseID {
			if proof.ManifestSHA256 != beforeManifest || len(proof.Nodes) != 4 || proof.Nodes[0].ID != state.Current.TargetID {
				return safeio.ErrChanged
			}
			matched++
		}
	}
	if matched != 1 {
		return safeio.ErrChanged
	}
	pending := state.Pending
	desired, err := storePointer(pending.Source.ReleaseID)
	if err != nil || desired != pending.Source || desired.ManifestSHA256 != desiredManifest {
		return errors.Join(safeio.ErrChanged, err)
	}
	if pending.Version != nil && (pending.Version.ReleaseID != desired.ReleaseID || pending.Version.ManifestSHA256 != desiredManifest || pending.Version.HomeID != state.RootID) {
		return safeio.ErrChanged
	}
	if pending.Stage != nil {
		p := pending.Stage
		if pending.Version != nil || pending.Current != nil || p.Version.ReleaseID != desired.ReleaseID || p.Version.ManifestSHA256 != desiredManifest || p.Version.HomeID != state.RootID {
			return safeio.ErrChanged
		}
	}
	if pending.CurrentStage != nil {
		p := pending.CurrentStage.Proof
		if pending.Stage != nil || pending.Current != nil || pending.Version == nil || len(pending.Version.Nodes) != 4 || p.Path != "current" || p.Root != store.Fingerprint() || p.ParentID != state.RootID || p.TargetRoot != "releases/"+desired.ReleaseID || p.TargetID != pending.Version.Nodes[0].ID || p.PreviousTemporary == "" {
			return safeio.ErrChanged
		}
	}
	if pending.Current != nil {
		p := pending.Current
		if pending.Version == nil || len(pending.Version.Nodes) != 4 || p.Root != store.Fingerprint() || p.ParentID != state.RootID || p.Path != "current" || p.TargetRoot != "releases/"+desired.ReleaseID || p.TargetID != pending.Version.Nodes[0].ID || p.PreviousTemporary == "" {
			return safeio.ErrChanged
		}
	}
	if pending.Bin != nil || pending.SourceAlias != nil || pending.BinStage != nil || pending.SourceAliasStage != nil {
		return safeio.ErrChanged // Upgrades retain the two original fixed aliases.
	}
	publication := FreshPublication{RootID: state.RootID, Skeleton: &selected.descriptor.Skeleton, Journal: &selected.descriptor.Journal, Descriptor: state.Descriptor, Receipt: state.Receipt}
	check := func() error {
		return checkWindowsCurrentPendingInventory(ctx, store, publication, state, func(proof safeio.WindowsImmutableReleaseProof) error {
			return store.CheckWindowsImmutableReleaseCheckpoint(ctx, proof)
		})
	}
	if err := check(); err != nil {
		return err
	}
	if err := i.check(ctx); err != nil {
		return err
	}
	return check()
}

//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
)

const windowsCurrentDescriptorFormat = "tenetora-windows-current-store-v1"
const windowsCurrentJournalPath = "state/go-v1/release-store/journal.jsonl"
const windowsCurrentJournalFormat = "tenetora-windows-current-journal-v1"

type windowsCurrentStoreDescriptor struct {
	Format          string                             `json:"format"`
	HomeFingerprint string                             `json:"home_fingerprint"`
	RootID          string                             `json:"root_id"`
	Skeleton        safeio.WindowsRuntimeSkeletonProof `json:"skeleton"`
	Journal         safeio.ControlJournalRef           `json:"journal"`
}
type windowsCurrentStoreInspection struct {
	descriptor windowsCurrentStoreDescriptor
	state      windowsCurrentStoreState
	journal    *safeio.ControlJournal
}

func (i *nativeInspection) loadWindowsCurrentStore(ctx context.Context) (selected *windowsCurrentStoreInspection, returned error) {
	selected, err := i.loadWindowsCurrentSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if selected.state.Pending != nil || windowsCurrentUnactivated(selected.state) || selected.state.Cleanup != nil && !selected.state.Cleanup.Complete {
		return nil, ErrStorePending
	}
	return selected, nil
}

// Loading original control inputs does not authorize an activation. Ordinary
// readers above continue to refuse pending operations; the machine-origin
// reader below separately authenticates the complete transitional inventory.
func (i *nativeInspection) loadWindowsCurrentSnapshot(ctx context.Context) (selected *windowsCurrentStoreInspection, returned error) {
	if cached, ok := i.platformStore.(*windowsCurrentStoreInspection); ok {
		return cached, nil
	}
	raw, err := i.readPrivate(ctx, StoreStatePath, strictjson.MaxBytes, 0600)
	if err != nil {
		return nil, err
	}
	var descriptor windowsCurrentStoreDescriptor
	if err := strictjson.DecodeFields(raw, &descriptor, "format", "home_fingerprint", "root_id", "skeleton", "journal"); err != nil {
		return nil, err
	}
	if descriptor.Format != windowsCurrentDescriptorFormat || descriptor.HomeFingerprint != i.store.Fingerprint() || descriptor.RootID == "" || descriptor.RootID != descriptor.Skeleton.NativeRootID() || descriptor.Skeleton.Path != filepath.Base(i.store.Path()) || len(descriptor.Skeleton.Nodes) != 5 || descriptor.Journal.HeaderProof.Root != i.store.Fingerprint() || descriptor.Journal.HeaderProof.Path != windowsCurrentJournalPath || descriptor.Journal.HeaderProof.ParentID != descriptor.Skeleton.Nodes[4].ID {
		return nil, safeio.ErrChanged
	}
	parent, err := safeio.OpenInput(filepath.Dir(i.store.Path()))
	if err != nil {
		return nil, err
	}
	retained := false
	defer func() {
		if !retained {
			returned = errors.Join(returned, parent.Close())
		}
	}()
	if err := parent.CheckWindowsRuntimeSkeletonDirectories(ctx, descriptor.Skeleton); err != nil {
		return nil, err
	}
	journal, err := i.store.OpenControlJournal(ctx, descriptor.Journal)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !retained {
			returned = errors.Join(returned, journal.Close())
		}
	}()
	stream, err := journal.Read(ctx)
	if err != nil {
		return nil, err
	}
	var header struct {
		Format string `json:"format"`
		Home   string `json:"home"`
		RootID string `json:"root_id"`
	}
	if err := strictjson.DecodeFields(stream.Header, &header, "format", "home", "root_id"); err != nil {
		return nil, err
	}
	if header.Format != windowsCurrentJournalFormat || header.Home != i.store.Fingerprint() || header.RootID != descriptor.RootID {
		return nil, safeio.ErrChanged
	}
	if len(stream.Entries) == 0 {
		return nil, ErrStorePending
	}
	var state windowsCurrentStoreState
	if err := decodeWindowsCurrentSnapshot(stream.Entries[len(stream.Entries)-1].Payload, &state); err != nil {
		return nil, err
	}
	if state.RootID != descriptor.RootID {
		return nil, safeio.ErrChanged
	}
	if state.Pending == nil && !windowsCurrentUnactivated(state) {
		if err := checkWindowsCurrentCommittedState(state); err != nil {
			return nil, err
		}
	}
	selected = &windowsCurrentStoreInspection{descriptor: descriptor, state: state, journal: journal}
	i.platformStore = selected
	i.extraChecks = append(i.extraChecks, journal.Check, func(ctx context.Context) error {
		return parent.CheckWindowsRuntimeSkeletonDirectories(ctx, descriptor.Skeleton)
	})
	i.extraCloses = append(i.extraCloses, journal.Close, parent.Close)
	retained = true
	return selected, nil
}

func checkWindowsCurrentCommittedState(state windowsCurrentStoreState) error {
	if state.Current == nil || state.Bin == nil || state.Source == nil || state.Current.Path != "current" || state.Bin.Path != "bin" || state.Source.Path != "source" || !strings.HasPrefix(state.Current.TargetRoot, "releases/") || len(state.History) == 0 || len(state.History) > StoreReleaseLimit || state.History[len(state.History)-1] != *state.Current || len(state.Releases) == 0 || len(state.Releases) > StoreReleaseLimit {
		return safeio.ErrChanged
	}
	_, err := storePointer(strings.TrimPrefix(state.Current.TargetRoot, "releases/"))
	if err != nil {
		return err
	}
	if c := state.Cleanup; c != nil {
		if len(c.Version.Nodes) != 4 || len(c.Version.Security) != 4 || c.Version.ReleaseID == "" || c.Location.Source != "releases/"+c.Version.ReleaseID || c.Location.Source == state.Current.TargetRoot || (!c.Moved && c.Progress != nil) {
			return safeio.ErrChanged
		}
		found := 0
		for _, p := range state.Releases {
			if p.ReleaseID == c.Version.ReleaseID {
				if !reflect.DeepEqual(p, c.Version) {
					return safeio.ErrChanged
				}
				found++
			}
		}
		if !c.Complete && found != 1 || c.Complete && found != 0 {
			return safeio.ErrChanged
		}
		if c.Complete && (!c.Moved || c.Progress == nil || !c.Progress.RootRemoved || !c.Progress.BinRemoved || c.Record == nil || c.Proposal != nil || c.Garbage != nil) {
			return safeio.ErrChanged
		}
	}
	return nil
}

func (i *nativeInspection) inspectWindowsCurrentActivation(ctx context.Context, b Bundle) error {
	selected, err := i.loadWindowsCurrentStore(ctx)
	if err != nil {
		return err
	}
	state := selected.state
	if state.Current.TargetRoot != "releases/"+releaseID(b) {
		return safeio.ErrChanged
	}
	check := func(ctx context.Context) error {
		if err := i.store.CheckSymlink(ctx, *state.Current); err != nil {
			return err
		}
		for _, alias := range []*safeio.SymlinkProof{state.Source, state.Bin} {
			if err := i.store.CheckWindowsRuntimeAlias(ctx, *alias, *state.Current); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return err
	}
	i.extraChecks = append(i.extraChecks, check)
	return nil
}

func (i *nativeInspection) windowsCurrentInventory(ctx context.Context, allowed map[string]string) error {
	selected, err := i.loadWindowsCurrentStore(ctx)
	if err != nil {
		return err
	}
	state := selected.state
	if err := addWindowsCurrentCleanupInventory(ctx, i.store, state, allowed); err != nil {
		return err
	}
	if c := state.Cleanup; c != nil {
		if !c.Complete {
			return ErrStorePending
		}
		check := func(ctx context.Context) (returned error) {
			raw, selected, err := i.store.SelectPublicationInput(ctx, *c.Record, c.Record.Path, strictjson.MaxBytes)
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, selected.Close()) }()
			o := &windowsCurrentCleanupOwner{store: i.store, state: state}
			return o.validateFinalRecord(ctx, raw)
		}
		if err := check(ctx); err != nil {
			return err
		}
		i.extraChecks = append(i.extraChecks, check)
	}
	if i.storeRegulars == nil {
		i.storeRegulars = map[string]bool{}
	}
	for _, name := range []string{"state", "state/go-v1", "state/go-v1/release-store"} {
		allowed[name] = "directory"
	}
	for _, name := range []string{StoreStatePath, StoreLockPath, windowsCurrentJournalPath, selected.descriptor.Journal.HeaderProof.Anchor} {
		allowed[name] = "file"
	}
	i.storeRegulars[selected.descriptor.Journal.HeaderProof.Anchor] = true
	for _, item := range []struct {
		path  string
		proof *safeio.PublicationProof
	}{{StoreStatePath, state.Descriptor}, {ReceiptPath, state.Receipt}} {
		if item.proof == nil {
			continue
		}
		proof := *item.proof
		if proof.Path != item.path || proof.Root != i.store.Fingerprint() || proof.Mode != 0600 {
			return safeio.ErrChanged
		}
		check := func(ctx context.Context) error { return i.store.CheckPublication(ctx, proof) }
		if err := check(ctx); err != nil {
			return err
		}
		i.extraChecks = append(i.extraChecks, check)
		allowed[proof.Anchor] = "file"
		i.storeRegulars[proof.Anchor] = true
	}
	// Recovery may retain the originally issued preparation name. Admit only
	// that same native journal object, selected through the original metadata.
	temporary := selected.descriptor.Journal.HeaderProof.Temporary
	if _, err := i.store.EntryMode(ctx, temporary); err == nil {
		metadata, err := i.privateMetadata(ctx, temporary, "file", 0600)
		if err != nil {
			return err
		}
		facts, err := metadata.Facts()
		if err != nil || facts.NativeID != selected.descriptor.Journal.HeaderProof.FileID {
			return errors.Join(safeio.ErrChanged, err)
		}
		allowed[temporary] = "file"
		i.storeRegulars[temporary] = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, p := range []*safeio.PublicationProof{state.Descriptor, state.Receipt} {
		if p == nil {
			continue
		}
		proof := *p
		if _, err := i.store.EntryMode(ctx, proof.Temporary); err == nil {
			if err := i.store.CheckPublicationFile(ctx, proof, proof.Temporary); err != nil {
				return err
			}
			allowed[proof.Temporary] = "file"
			i.storeRegulars[proof.Temporary] = true
			i.extraChecks = append(i.extraChecks, func(ctx context.Context) error { return i.store.CheckPublicationFile(ctx, proof, proof.Temporary) })
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	expected := map[string]bool{}
	for _, proof := range state.Releases {
		proof := proof
		if expected[proof.ReleaseID] {
			return safeio.ErrChanged
		}
		expected[proof.ReleaseID] = true
		check := func(ctx context.Context) error {
			bundle, err := readStoredRelease(ctx, i.store, proof.ReleaseID)
			if err != nil {
				return err
			}
			return i.store.CheckWindowsImmutableRelease(ctx, windowsCurrentImage(bundle), proof)
		}
		if err := check(ctx); err != nil {
			return err
		}
		i.extraChecks = append(i.extraChecks, check)
	}
	entries, err := i.store.ReadDirBounded(ctx, "releases", len(expected))
	if err != nil || len(entries) != len(expected) {
		return errors.Join(safeio.ErrChanged, err)
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return safeio.ErrChanged
		}
	}
	if !expected[strings.TrimPrefix(state.Current.TargetRoot, "releases/")] {
		return safeio.ErrChanged
	}
	if i.storeTargets == nil {
		i.storeTargets = map[string]string{}
	}
	for index, proof := range state.History {
		proof := proof
		location := proof.Path
		if index < len(state.History)-1 {
			location = state.History[index+1].PreviousTemporary
		}
		if proof.Path != "current" || proof.Root != i.store.Fingerprint() {
			return safeio.ErrChanged
		}
		check := func(ctx context.Context) error { return i.store.CheckSymlinkFile(ctx, proof, location) }
		if err := check(ctx); err != nil {
			return err
		}
		i.extraChecks = append(i.extraChecks, check)
		allowed[location] = "link"
		allowed[proof.Anchor] = "file"
		i.storeRegulars[proof.Anchor] = true
		i.storeTargets[location] = proof.Target
	}
	for _, proof := range []safeio.SymlinkProof{*state.Source, *state.Bin} {
		allowed[proof.Path] = "link"
		allowed[proof.Anchor] = "file"
		i.storeRegulars[proof.Anchor] = true
		i.storeTargets[proof.Path] = proof.Target
	}
	return nil
}

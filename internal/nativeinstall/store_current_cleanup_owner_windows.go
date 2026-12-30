//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// windowsCurrentCleanupOwner retains only original control objects. A full
// live selection must authenticate their handoff before its release-data
// handles close. The enclosing maintenance lease remains the domain owner.
type windowsCurrentCleanupOwner struct {
	inspection                *nativeInspection
	store                     *safeio.Store
	parent                    *safeio.Store
	descriptor                windowsCurrentStoreDescriptor
	state                     windowsCurrentStoreState
	journal                   *safeio.ControlJournal
	stream                    safeio.ControlJournalRead
	origin                    *windowsCurrentOriginLease
	held                      *safeio.NativeLock
	storeLock                 safeio.WindowsRetirementFile
	ready                     bool
	closed                    bool
	closeErr                  error
	journalAppends            uint64
	journalUncertain          uint64
	targetWrites              bool
	beforeSnapshotObservation func() // Same-package failure seam; nil in production.
}

// This opener accepts a complete current store. Cleanup recovery will consume
// its separately recorded transition, rather than weakening this live handoff.
func openWindowsCurrentCleanupOwner(ctx context.Context, home string) (owner *windowsCurrentCleanupOwner, returned error) {
	live, err := SelectStore(ctx, home)
	if err != nil {
		return nil, cleanupOwnerError("live-selection", err)
	}
	defer func() { returned = errors.Join(returned, cleanupOwnerError("live-close", live.Close())) }()
	if live.Receipt.Activation != StoreActivationWindowsCurrent {
		return nil, ErrNotStore
	}
	baseline, ok := live.inspection.platformStore.(*windowsCurrentStoreInspection)
	if !ok || baseline.state.Pending != nil || windowsCurrentUnactivated(baseline.state) {
		return nil, ErrStorePending
	}
	before, err := baseline.journal.Read(ctx)
	if err != nil {
		return nil, cleanupOwnerError("live-journal-read", err)
	}
	result, err := openWindowsCurrentCleanupControls(ctx, home)
	if err != nil {
		return nil, cleanupOwnerError("new-controls", err)
	}
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, cleanupOwnerError("failed-controls-close", result.Close()))
		}
	}()
	oldInput, newInput := live.inspection.inputs[StoreStatePath], result.inspection.inputs[StoreStatePath]
	if oldInput == nil || newInput == nil {
		return nil, cleanupOwnerError("missing-original-input", safeio.ErrChanged)
	}
	oldFacts, err := oldInput.Facts()
	if err != nil {
		return nil, cleanupOwnerError("live-input-facts", err)
	}
	newFacts, err := newInput.Facts()
	if err != nil || oldFacts.NativeID != newFacts.NativeID || oldFacts.SHA256 != newFacts.SHA256 || oldFacts.Size != newFacts.Size ||
		!reflect.DeepEqual(baseline.descriptor, result.descriptor) || !reflect.DeepEqual(baseline.state, result.state) ||
		before.SHA256 != result.stream.SHA256 || before.Size != result.stream.Size {
		return nil, fmt.Errorf("%w: cleanup owner original comparison (native_id=%t bytes=%t size=%t descriptor=%t state=%t stream_sha=%t stream_size=%t)", errors.Join(safeio.ErrChanged, err), oldFacts.NativeID == newFacts.NativeID, oldFacts.SHA256 == newFacts.SHA256, oldFacts.Size == newFacts.Size, reflect.DeepEqual(baseline.descriptor, result.descriptor), reflect.DeepEqual(baseline.state, result.state), before.SHA256 == result.stream.SHA256, before.Size == result.stream.Size)
	}
	if err := errors.Join(cleanupOwnerError("live-final-check", live.Check(ctx)), cleanupOwnerError("live-final-close", live.Close())); err != nil {
		return nil, err
	}
	if err := result.Check(ctx); err != nil {
		return nil, cleanupOwnerError("controls-final-check", err)
	}
	keep = true
	return result, nil
}

func cleanupOwnerError(phase string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("cleanup owner %s: %w", phase, err)
}

func openWindowsCurrentCleanupControls(ctx context.Context, home string) (owner *windowsCurrentCleanupOwner, returned error) {
	store, err := safeio.Open(home)
	if err != nil {
		return nil, err
	}
	i := &nativeInspection{store: store, metadata: map[string]*safeio.MetadataVersion{}, inputs: map[string]*safeio.InputVersion{}, storeV3: true}
	result := &windowsCurrentCleanupOwner{inspection: i, store: store}
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, result.Close())
		}
	}()
	if _, err := i.privateMetadata(ctx, ".", "directory", 0700); err != nil {
		return nil, err
	}
	selected, err := i.loadWindowsCurrentSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if selected.state.Pending != nil || windowsCurrentUnactivated(selected.state) {
		return nil, ErrStorePending
	}
	result.descriptor, result.state, result.journal = selected.descriptor, selected.state, selected.journal
	result.stream, err = selected.journal.Read(ctx)
	if err != nil {
		return nil, err
	}
	parent, err := safeio.Open(filepath.Dir(store.Path()))
	if err != nil {
		return nil, err
	}
	result.parent = parent
	i.extraCloses = append(i.extraCloses, parent.Close)
	state, descriptor := result.state, result.descriptor
	var reference *WindowsCurrentOriginReference
	var publication FreshPublication
	if state.OriginIssued != nil {
		checkpoint := state.OriginIssued
		publication = checkpoint.Publication
		if publication.RootID != state.RootID || publication.Skeleton == nil || publication.Journal == nil ||
			!reflect.DeepEqual(*publication.Skeleton, descriptor.Skeleton) || !reflect.DeepEqual(*publication.Journal, descriptor.Journal) ||
			!reflect.DeepEqual(publication.Descriptor, state.Descriptor) || !reflect.DeepEqual(publication.Receipt, state.Receipt) ||
			!checkpoint.Reference.Confirmed || state.Origin == nil || !state.Origin.Confirmed || !reflect.DeepEqual(*state.Origin, checkpoint.Reference) {
			return nil, safeio.ErrChanged
		}
		reference = &checkpoint.Reference
	} else if state.Origin != nil {
		if !state.Origin.Confirmed {
			return nil, ErrStorePending
		}
		reference, publication = state.Origin, windowsOriginPublication(descriptor, state)
	}
	// Keep the established parent-origin -> home-store lock order. The
	// confirmed origin is reselected through its recorded publication proof.
	if reference != nil {
		result.origin, err = openWindowsCurrentOriginLease(ctx, parent, store.Path(), publication, *reference)
		if err != nil {
			return nil, err
		}
	} else if _, err := parent.EntryKind(windowsOriginNameForStore(store)); !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	result.held, err = store.LockExistingNative(ctx, StoreLockPath)
	if err != nil {
		return nil, err
	}
	result.storeLock, err = result.held.SelectWindowsFile(ctx)
	if err != nil {
		return nil, err
	}
	if state.OriginIssued != nil {
		if err := validateWindowsOriginStoreLock(state.OriginIssued.StoreLock, state.RootID); err != nil {
			return nil, err
		}
		if err := result.held.CheckWindowsFile(ctx, state.OriginIssued.StoreLock); err != nil {
			return nil, err
		}
		result.storeLock = state.OriginIssued.StoreLock
	}
	if result.origin != nil {
		writes, err := result.origin.Confirm(ctx, nil)
		if err != nil || writes {
			return nil, errors.Join(safeio.ErrChanged, err)
		}
	}
	result.ready = true
	if err := result.Check(ctx); err != nil {
		return nil, err
	}
	if err := result.journal.ConfirmDurable(ctx); err != nil {
		return nil, err
	}
	if err := result.Check(ctx); err != nil {
		return nil, err
	}
	keep = true
	return result, nil
}

func (o *windowsCurrentCleanupOwner) Check(ctx context.Context) error {
	if o == nil || o.closed || !o.ready || o.held == nil {
		return safeio.ErrChanged
	}
	if err := errors.Join(o.held.CheckWindowsFile(ctx, o.storeLock), o.inspection.check(ctx)); err != nil {
		return err
	}
	for _, proof := range []*safeio.PublicationProof{o.state.Descriptor, o.state.Receipt} {
		if proof == nil {
			return safeio.ErrChanged
		}
		if err := o.store.CheckPublication(ctx, *proof); err != nil {
			return err
		}
	}
	if o.state.Current == nil {
		return safeio.ErrChanged
	}
	if err := o.store.CheckSymlink(ctx, *o.state.Current); err != nil {
		return err
	}
	for _, alias := range []*safeio.SymlinkProof{o.state.Bin, o.state.Source} {
		if alias == nil {
			return safeio.ErrChanged
		}
		if err := o.store.CheckWindowsRuntimeAlias(ctx, *alias, *o.state.Current); err != nil {
			return err
		}
	}
	if o.origin != nil {
		if err := o.origin.Check(ctx); err != nil {
			return err
		}
	}
	stream, err := o.journal.Read(ctx)
	if err != nil || stream.SHA256 != o.stream.SHA256 || stream.Size != o.stream.Size {
		return errors.Join(safeio.ErrChanged, err)
	}
	return ctx.Err()
}

func (o *windowsCurrentCleanupOwner) Close() error {
	if o == nil {
		return nil
	}
	if o.closed {
		return o.closeErr
	}
	var err error
	if o.ready {
		err = o.Check(context.Background())
	}
	o.closed = true
	if o.held != nil {
		err = errors.Join(err, o.held.Close())
	}
	if o.origin != nil {
		err = errors.Join(err, o.origin.Close())
	}
	if o.inspection != nil {
		err = errors.Join(err, o.inspection.close())
	}
	o.closeErr = err
	return o.closeErr
}

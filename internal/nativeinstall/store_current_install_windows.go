//go:build windows

package nativeinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"io/fs"
	"path/filepath"
	"reflect"
)

func installWindowsCurrentFresh(ctx context.Context, source, home, expected string, beforeActivate func() error, hooks *windowsStoreInstallHooks, keepCurrent bool) (returned Result, returnedErr error) {
	out := StoreOutcome{Phase: "source-verify", RecoveryPath: StoreStatePath}
	defer func() {
		if returnedErr != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites
			returnedErr = storeFailure(out, returnedErr)
		}
		if returned != (Result{}) {
			copy := out
			returned.StoreOutcome = &copy
			returned.StoreStatePath = StoreStatePath
		}
	}()
	bundle, err := Verify(source, expected)
	if err != nil {
		return Result{}, err
	}
	returned = result(bundle, "activation-pending")
	out.SourceVerified = true
	owner, _ := ctx.Value(freshPublisherKey{}).(freshPublisher)
	originPublisher, _ := ctx.Value(windowsOriginPublisherKey{}).(windowsOriginPublisher)
	if owner.issue == nil {
		return returned, errors.New("current fresh installation requires its original publication owner")
	}
	absolute, err := filepath.Abs(home)
	if err != nil {
		return returned, err
	}
	parent, err := safeio.Open(filepath.Dir(absolute))
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, parent.Close()) }()
	leaf := filepath.Base(absolute)
	publication := FreshPublication{ManifestSHA256: expected}
	if owner.previous != nil {
		publication = *owner.previous
		out.RecoveryRequired = true
		if publication.ManifestSHA256 != expected || publication.Skeleton == nil || publication.RootID != publication.Skeleton.NativeRootID() {
			return returned, safeio.ErrChanged
		}
	}
	if publication.Skeleton != nil && (publication.Skeleton.Path != leaf || publication.Skeleton.Root != parent.Fingerprint() || publication.Skeleton.NativeRootID() != publication.RootID) {
		return returned, safeio.ErrChanged
	}
	phase := func(name string) error {
		out.Phase = name
		if hooks != nil && hooks.phase != nil {
			return hooks.phase(name)
		}
		return ctx.Err()
	}
	issue := func() error {
		if err := owner.issue(publication); err != nil {
			return err
		}
		return ctx.Err()
	}
	if publication.Skeleton == nil || len(publication.Skeleton.Nodes) < 5 {
		if publication.Skeleton == nil && beforeActivate != nil {
			if err := beforeActivate(); err != nil {
				return returned, err
			}
		}
		proof, native, err := parent.PublishWindowsRuntimeSkeleton(ctx, leaf, publication.Skeleton, func(p safeio.WindowsRuntimeSkeletonProof) error {
			publication.Skeleton = &p
			publication.RootID = p.NativeRootID()
			if err := issue(); err != nil {
				return err
			}
			return phase("fresh-skeleton-checkpoint")
		})
		out.TargetWrites = out.TargetWrites || native.TargetWrites || native.MaybeCreated
		if err != nil {
			return returned, err
		}
		publication.Skeleton = &proof
	}
	if err := parent.CheckWindowsRuntimeSkeletonDirectories(ctx, *publication.Skeleton); err != nil {
		return returned, err
	}
	s, err := safeio.Open(absolute)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, s.Close()) }()
	rootOriginal, err := s.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, rootOriginal.Close()) }()
	rootFacts, err := rootOriginal.Facts()
	if err != nil || rootFacts.NativeID != publication.RootID {
		return returned, errors.Join(safeio.ErrChanged, err)
	}
	preState := windowsCurrentStoreState{RootID: publication.RootID}
	var preJournal safeio.ControlJournalRead
	if publication.Journal != nil {
		read, err := s.ReadControlJournalAnchor(ctx, *publication.Journal)
		if err != nil {
			return returned, err
		}
		preJournal = read
		if len(read.Entries) > 0 {
			if err := decodeWindowsCurrentSnapshot(read.Entries[len(read.Entries)-1].Payload, &preState); err != nil {
				return returned, err
			}
		}
		if preState.RootID != publication.RootID {
			return returned, safeio.ErrChanged
		}
	}
	precheck := func() error {
		return checkWindowsCurrentControlInventory(ctx, s, publication, preState, func(proof safeio.WindowsImmutableReleaseProof) error {
			return s.CheckWindowsImmutableReleasePrefix(ctx, windowsCurrentImage(bundle), proof)
		}, true)
	}
	if err := precheck(); err != nil {
		return returned, err
	}
	var held *safeio.NativeLock
	if publication.Journal != nil {
		held, err = s.LockExistingNative(ctx, StoreLockPath)
	} else {
		held, err = s.LockNative(ctx, StoreLockPath)
	}
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, held.Close()) }()
	originalStoreLock, err := held.SelectWindowsFile(ctx)
	if err != nil {
		return returned, err
	}
	if originPublisher.initial != nil {
		if cp := originPublisher.initial(); cp != nil {
			if err := validateWindowsOriginStoreLock(cp.StoreLock, publication.RootID); err != nil {
				return returned, err
			}
			if err := held.CheckWindowsFile(ctx, cp.StoreLock); err != nil {
				return returned, err
			}
			originalStoreLock = cp.StoreLock
		}
	}
	if originPublisher.storeLock != nil {
		if err := originPublisher.storeLock(originalStoreLock); err != nil {
			return returned, err
		}
	}
	checkOwner := func() error {
		return errors.Join(held.CheckWindowsFile(ctx, originalStoreLock), rootOriginal.CheckDirectory(ctx, s, "."), parent.CheckWindowsRuntimeSkeletonDirectories(ctx, *publication.Skeleton))
	}
	if err := checkOwner(); err != nil {
		return returned, err
	}
	if publication.Journal != nil {
		read, err := s.ReadControlJournalAnchor(ctx, *publication.Journal)
		if err != nil {
			return returned, err
		}
		if read.SHA256 != preJournal.SHA256 || read.Size != preJournal.Size {
			return returned, safeio.ErrChanged
		}
	}
	if err := precheck(); err != nil {
		return returned, err
	}
	var journal *safeio.ControlJournal
	if publication.Journal == nil {
		header, err := json.Marshal(map[string]string{"format": windowsCurrentJournalFormat, "home": s.Fingerprint(), "root_id": publication.RootID})
		if err != nil {
			return returned, err
		}
		created, _, err := s.CreateControlJournalAuthorized(ctx, windowsCurrentJournalPath, header, 64*1024*1024, func(ref safeio.ControlJournalRef) error {
			publication.Journal = &ref
			if err := issue(); err != nil {
				return safeio.RetainIssuedPublication(ref.HeaderProof, err)
			}
			if err := phase("fresh-journal-issued"); err != nil {
				return safeio.RetainIssuedPublication(ref.HeaderProof, err)
			}
			return nil
		})
		out.TargetWrites = true
		if err != nil {
			return returned, err
		}
		journal = created
	} else {
		if _, err := s.EntryKind(windowsCurrentJournalPath); errors.Is(err, fs.ErrNotExist) {
			if err := s.RestorePreviousPublication(ctx, publication.Journal.HeaderProof, nil); err != nil {
				return returned, err
			}
			out.TargetWrites = true
		} else if err != nil {
			return returned, err
		}
		journal, err = s.OpenControlJournal(ctx, *publication.Journal)
		if err != nil {
			return returned, err
		}
	}
	defer func() { returnedErr = errors.Join(returnedErr, journal.Close()) }()
	stream, err := journal.Read(ctx)
	if err != nil {
		return returned, err
	}
	state := windowsCurrentStoreState{RootID: publication.RootID}
	if len(stream.Entries) > 0 {
		if err := decodeWindowsCurrentSnapshot(stream.Entries[len(stream.Entries)-1].Payload, &state); err != nil {
			return returned, err
		}
		if state.RootID != publication.RootID {
			return returned, safeio.ErrChanged
		}
	}
	if originPublisher.bind != nil {
		checkpointPersisted := state.OriginIssued != nil
		if state.OriginIssued == nil && originPublisher.initial != nil {
			state.OriginIssued = originPublisher.initial()
		}
		if state.OriginIssued != nil {
			if err := held.CheckWindowsFile(ctx, state.OriginIssued.StoreLock); err != nil {
				return returned, err
			}
		}
		inventoryPublication := publication
		if state.OriginIssued != nil {
			inventoryPublication = state.OriginIssued.Publication
		}
		if inventoryPublication.RootID != publication.RootID || inventoryPublication.ManifestSHA256 != expected || !reflect.DeepEqual(inventoryPublication.Skeleton, publication.Skeleton) || !reflect.DeepEqual(inventoryPublication.Journal, publication.Journal) {
			return returned, safeio.ErrChanged
		}
		if err := checkWindowsCurrentControlInventory(ctx, s, inventoryPublication, state, func(proof safeio.WindowsImmutableReleaseProof) error {
			return s.CheckWindowsImmutableReleasePrefix(ctx, windowsCurrentImage(bundle), proof)
		}, true); err != nil {
			return returned, err
		}
		if state.OriginIssued != nil {
			if err := journal.ConfirmDurable(ctx); err != nil {
				return returned, err
			}
		}
		observeIssued := func(checkpoint WindowsCurrentOriginCheckpoint) error {
			if err := checkOwner(); err != nil {
				return err
			}
			p := checkpoint.Publication
			if p.RootID != publication.RootID || p.ManifestSHA256 != expected || !reflect.DeepEqual(p.Skeleton, publication.Skeleton) || !reflect.DeepEqual(p.Journal, publication.Journal) {
				return safeio.ErrChanged
			}
			publication = p
			state.Descriptor, state.Receipt = p.Descriptor, p.Receipt
			state.OriginIssued = &checkpoint
			if err := checkWindowsCurrentControlInventory(ctx, s, publication, state, func(proof safeio.WindowsImmutableReleaseProof) error {
				return s.CheckWindowsImmutableReleasePrefix(ctx, windowsCurrentImage(bundle), proof)
			}, true); err != nil {
				return err
			}
			state.recordUnconfirmed = true
			raw, err := json.Marshal(state)
			if err != nil {
				return err
			}
			result, err := journal.Append(ctx, raw)
			state.recordUnconfirmed = !result.Appended || !result.Durable
			out.TargetWrites = out.TargetWrites || result.Appended || result.RecoveryRequired
			if err != nil {
				return err
			}
			if !result.Appended || !result.Durable {
				return safeio.ErrChanged
			}
			checkpointPersisted = true
			name := "origin-issued-prospective"
			if checkpoint.Reference.Confirmed {
				name = "origin-issued-confirmed"
			}
			if err := phase(name); err != nil {
				return err
			}
			return checkOwner()
		}
		bound, err := originPublisher.bind(state.OriginIssued, observeIssued)
		if err != nil {
			return returned, err
		}
		if bound != nil {
			if bound.RootID != publication.RootID || bound.ManifestSHA256 != expected || !reflect.DeepEqual(bound.Skeleton, publication.Skeleton) || !reflect.DeepEqual(bound.Journal, publication.Journal) {
				return returned, safeio.ErrChanged
			}
			publication = *bound
			state.Descriptor, state.Receipt = publication.Descriptor, publication.Receipt
		}
		if !checkpointPersisted && state.OriginIssued != nil {
			if err := observeIssued(*state.OriginIssued); err != nil {
				return returned, err
			}
		}
	}
	publishControl := func(name string, raw []byte, slot **safeio.PublicationProof, phaseName string) error {
		if *slot == nil {
			err := s.PublishModeContext(ctx, name, raw, 0600, func(p safeio.PublicationProof) error {
				*slot = &p
				if err := issue(); err != nil {
					return safeio.RetainIssuedPublication(p, err)
				}
				if err := phase(phaseName); err != nil {
					return safeio.RetainIssuedPublication(p, err)
				}
				return nil
			})
			out.TargetWrites = true
			return err
		}
		p := **slot
		if p.Path != name || p.Root != s.Fingerprint() || p.SHA != digest(raw) {
			return safeio.ErrChanged
		}
		if _, err := s.EntryKind(name); errors.Is(err, fs.ErrNotExist) {
			if err := s.RestorePreviousPublication(ctx, p, nil); err != nil {
				return err
			}
			out.TargetWrites = true
		} else if err != nil {
			return err
		}
		data, selected, err := s.SelectPublicationInput(ctx, p, name, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		checkErr := selected.Check(ctx, s, name)
		closeErr := selected.Close()
		if !bytes.Equal(data, raw) {
			return errors.Join(safeio.ErrChanged, checkErr, closeErr)
		}
		return errors.Join(checkErr, closeErr)
	}
	descriptor := windowsCurrentStoreDescriptor{Format: windowsCurrentDescriptorFormat, HomeFingerprint: s.Fingerprint(), RootID: publication.RootID, Skeleton: *publication.Skeleton, Journal: *publication.Journal}
	descriptorRaw, err := json.Marshal(descriptor)
	if err != nil {
		return returned, err
	}
	if err := publishControl(StoreStatePath, descriptorRaw, &publication.Descriptor, "fresh-descriptor-issued"); err != nil {
		return returned, err
	}
	state.Descriptor = publication.Descriptor
	receiptRaw, err := json.Marshal(storeReceiptFor(s.Fingerprint(), StoreActivationWindowsCurrent))
	if err != nil {
		return returned, err
	}
	if err := publishControl(ReceiptPath, receiptRaw, &publication.Receipt, "fresh-receipt-issued"); err != nil {
		return returned, err
	}
	state.Receipt = publication.Receipt
	if err := checkWindowsCurrentPending(ctx, s, publication, state, bundle); err != nil {
		return returned, err
	}
	save := func(name string) (safeio.ControlJournalOutcome, error) {
		if err := checkOwner(); err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		if err := checkWindowsCurrentPending(ctx, s, publication, state, bundle); err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		if originPublisher.check != nil && state.Origin != nil && state.Origin.Confirmed {
			if err := originPublisher.check(*state.Origin); err != nil {
				return safeio.ControlJournalOutcome{}, err
			}
		}
		raw, err := json.Marshal(state)
		if err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		outcome, err := journal.Append(ctx, raw)
		if err != nil {
			return outcome, err
		}
		return outcome, phase(name)
	}
	observeOrigin := func(reference WindowsCurrentOriginReference) error {
		// This callback runs before the parent proposal becomes public. Check
		// our retained root/lock and append only to the original journal.
		if err := checkOwner(); err != nil {
			return err
		}
		state.Origin = &reference
		state.recordUnconfirmed = true
		phaseName := "origin-prospective"
		if reference.Confirmed {
			// The same observer seals the actual public object after selection.
			// A failed append never turns the in-memory value into evidence.
			phaseName = "origin-confirmed"
		}
		result, err := save(phaseName)
		state.recordUnconfirmed = !result.Appended || !result.Durable
		out.TargetWrites = out.TargetWrites || result.Appended || result.RecoveryRequired
		if err != nil {
			return err
		}
		if !result.Appended || !result.Durable {
			return safeio.ErrChanged
		}
		return checkOwner()
	}
	if originPublisher.seal != nil {
		if state.OriginIssued == nil || state.Origin != nil {
			return returned, safeio.ErrChanged
		}
		if err := originPublisher.seal(state.OriginIssued.Reference, observeOrigin); err != nil {
			return returned, err
		}
	}
	priorRecovery := out.RecoveryRequired
	priorWrites := out.TargetWrites
	out, err = applyWindowsCurrentStore(ctx, s, bundle, &state, save, func() error {
		if err := checkOwner(); err != nil {
			return err
		}
		if originPublisher.check != nil {
			if state.Origin == nil {
				return safeio.ErrChanged
			}
			if beforeActivate != nil {
				if err := beforeActivate(); err != nil {
					return err
				}
			}
			return originPublisher.check(*state.Origin)
		}
		return issue() // Recheck the enclosing original owner before current capture.
	})
	out.TargetWrites = out.TargetWrites || priorWrites
	if err != nil {
		out.RecoveryRequired = out.RecoveryRequired || priorRecovery
		return returned, err
	}
	repeated := out.Phase == "already-current-no-barriers"
	if err := checkOwner(); err != nil {
		return returned, err
	}
	if _, _, err := InspectContext(ctx, absolute); err != nil {
		return returned, err
	}
	if err := phase("terminal-verified"); err != nil {
		return returned, err
	}
	if repeated {
		returned.Status = "already-installed"
	} else {
		returned.Status = "installed"
	}
	return returned, nil
}

func decodeWindowsCurrentSnapshot(raw []byte, state *windowsCurrentStoreState) error {
	fields := []string{"descriptor", "receipt", "root_id", "current", "bin", "source", "history", "releases", "pending"}
	var object map[string]json.RawMessage
	if err := strictjson.Decode(raw, &object); err != nil {
		return err
	}
	if _, exists := object["origin"]; exists {
		fields = append(fields, "origin")
	}
	if _, exists := object["origin_issued"]; exists {
		fields = append(fields, "origin_issued")
	}
	if _, exists := object["cleanup"]; exists {
		fields = append(fields, "cleanup")
	}
	return decodeStoreControl(raw, state, map[string]bool{"descriptor": true, "receipt": true, "current": true, "bin": true, "source": true, "history": true, "releases": true, "pending": true, "cleanup": true}, fields...)
}

func windowsCurrentHome(ctx context.Context, home string) (current bool, returned error) {
	store, err := safeio.OpenInput(home)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	metadata, err := store.SelectMetadata(ctx, ReceiptPath, safeio.MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	raw, input, err := store.SelectInputFromMetadata(ctx, ReceiptPath, strictjson.MaxBytes, metadata)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	receipt, err := DecodeReceipt(raw)
	if err != nil {
		return false, err
	}
	if err := input.Check(ctx, store, ReceiptPath); err != nil {
		return false, err
	}
	return receipt.Format == ReceiptFormatV3 && receipt.Activation == StoreActivationWindowsCurrent, nil
}

func installWindowsCurrentExisting(ctx context.Context, source, home, expected string, beforeActivate func() error, hooks *windowsStoreInstallHooks, keepCurrent bool) (returned Result, returnedErr error) {
	out := StoreOutcome{Phase: "source-verify", RecoveryPath: StoreStatePath}
	defer func() {
		if returnedErr != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites
			returnedErr = storeFailure(out, returnedErr)
		}
		if returned != (Result{}) {
			copy := out
			returned.StoreOutcome = &copy
			returned.StoreStatePath = StoreStatePath
		}
	}()
	bundle, err := Verify(source, expected)
	if err != nil {
		return returned, err
	}
	returned = result(bundle, "activation-pending")
	out.SourceVerified = true
	if err := installcoord.CheckMaintenance(ctx, home); err != nil {
		if errors.Is(err, installcoord.ErrPendingReleaseCleanup) {
			out.RecoveryRequired, out.Phase, out.RecoveryPath = true, "cleanup-pending", windowsCurrentCleanupPath
		}
		return returned, err
	}
	s, err := safeio.Open(home)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, s.Close()) }()
	metadata, err := s.SelectMetadata(ctx, StoreStatePath, safeio.MetadataPrivateOwned)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, metadata.Close()) }()
	raw, original, err := s.SelectInputFromMetadata(ctx, StoreStatePath, strictjson.MaxBytes, metadata)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, original.Close()) }()
	var descriptor windowsCurrentStoreDescriptor
	if err := strictjson.DecodeFields(raw, &descriptor, "format", "home_fingerprint", "root_id", "skeleton", "journal"); err != nil {
		return returned, err
	}
	if descriptor.Format != windowsCurrentDescriptorFormat || descriptor.HomeFingerprint != s.Fingerprint() || descriptor.RootID != descriptor.Skeleton.NativeRootID() || descriptor.Journal.HeaderProof.Path != windowsCurrentJournalPath {
		return returned, safeio.ErrChanged
	}
	parent, err := safeio.Open(filepath.Dir(s.Path()))
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, parent.Close()) }()
	if err := parent.CheckWindowsRuntimeSkeletonDirectories(ctx, descriptor.Skeleton); err != nil {
		return returned, err
	}
	journal, err := s.OpenControlJournal(ctx, descriptor.Journal)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, journal.Close()) }()
	stream, err := journal.Read(ctx)
	if err != nil || len(stream.Entries) == 0 {
		return returned, errors.Join(ErrStorePending, err)
	}
	var state windowsCurrentStoreState
	if err := decodeWindowsCurrentSnapshot(stream.Entries[len(stream.Entries)-1].Payload, &state); err != nil {
		return returned, err
	}
	initial := state.Current == nil
	if state.Cleanup != nil && !state.Cleanup.Complete {
		out.RecoveryRequired, out.Phase, out.RecoveryPath = true, "cleanup-pending", windowsCurrentCleanupPath
		return returned, errWindowsCurrentCleanupPending
	}
	bootstrap := windowsCurrentUnactivated(state)
	out.RecoveryRequired = state.Pending != nil || bootstrap
	if state.RootID != descriptor.RootID || state.Descriptor == nil || state.Receipt == nil {
		return returned, safeio.ErrChanged
	}
	if state.Pending != nil && state.Pending.Source.ManifestSHA256 != expected {
		return returned, errors.New("pending current operation requires its exact original source")
	}
	var originLease *windowsCurrentOriginLease
	var originReference *WindowsCurrentOriginReference
	var originPublication FreshPublication
	if state.OriginIssued != nil {
		cp := state.OriginIssued
		p := cp.Publication
		if p.RootID != state.RootID || p.Skeleton == nil || p.Journal == nil || !reflect.DeepEqual(*p.Skeleton, descriptor.Skeleton) || !reflect.DeepEqual(*p.Journal, descriptor.Journal) || !reflect.DeepEqual(p.Descriptor, state.Descriptor) || !reflect.DeepEqual(p.Receipt, state.Receipt) {
			return returned, safeio.ErrChanged
		}
		if initial && p.ManifestSHA256 != expected {
			return returned, errors.New("pending origin requires its exact original source")
		}
		if state.Origin != nil {
			want := cp.Reference
			if !state.Origin.Confirmed {
				want.Confirmed = false
				want.Native = nil
			}
			if !cp.Reference.Confirmed || !reflect.DeepEqual(*state.Origin, want) {
				return returned, safeio.ErrChanged
			}
		}
		originReference = &cp.Reference
		originPublication = p
	} else if state.Origin != nil {
		originReference = state.Origin
		originPublication = windowsOriginPublication(descriptor, state)
	}
	if originReference != nil {
		originLease, err = openWindowsCurrentOriginLease(ctx, parent, s.Path(), originPublication, *originReference)
		if err != nil {
			return returned, err
		}
		defer func() { returnedErr = errors.Join(returnedErr, originLease.Close()) }()
	} else if _, err := parent.EntryKind(windowsOriginNameForStore(s)); !errors.Is(err, fs.ErrNotExist) {
		// Historical records without a creator reference preserve the parent
		// object. Matching origin bytes do not authorize adopting it.
		return returned, errors.Join(safeio.ErrChanged, err)
	}
	held, err := s.LockExistingNative(ctx, StoreLockPath)
	if err != nil {
		return returned, err
	}
	defer func() { returnedErr = errors.Join(returnedErr, held.Close()) }()
	storeLockOriginal, err := held.SelectWindowsFile(ctx)
	if err != nil {
		return returned, err
	}
	if state.OriginIssued != nil {
		if err := validateWindowsOriginStoreLock(state.OriginIssued.StoreLock, state.RootID); err != nil {
			return returned, err
		}
		if err := held.CheckWindowsFile(ctx, state.OriginIssued.StoreLock); err != nil {
			return returned, err
		}
		storeLockOriginal = state.OriginIssued.StoreLock
	}
	checkHome := func() error {
		return errors.Join(held.CheckWindowsFile(ctx, storeLockOriginal), original.Check(ctx, s, StoreStatePath), journal.Check(ctx), parent.CheckWindowsRuntimeSkeletonDirectories(ctx, descriptor.Skeleton))
	}
	if err := checkHome(); err != nil {
		return returned, err
	}
	if err := installcoord.CheckMaintenance(ctx, home); err != nil {
		return returned, err
	}
	if originReference != nil && (state.Pending != nil || bootstrap || state.Origin == nil || !state.Origin.Confirmed) {
		// A complete tail may have been visible after a prior failed flush.
		// Reconfirm this same original journal before consuming its proposal.
		if err := journal.ConfirmDurable(ctx); err != nil {
			return returned, err
		}
	}
	lockedStream, err := journal.Read(ctx)
	if err != nil || lockedStream.SHA256 != stream.SHA256 {
		return returned, errors.Join(safeio.ErrChanged, err)
	}
	publication := FreshPublication{RootID: state.RootID, ManifestSHA256: expected, Skeleton: &descriptor.Skeleton, Journal: &descriptor.Journal, Descriptor: state.Descriptor, Receipt: state.Receipt}
	if err := checkWindowsCurrentPending(ctx, s, publication, state, bundle); err != nil {
		return returned, err
	}
	appendOrigin := func(reference WindowsCurrentOriginReference, issued bool) error {
		if err := checkHome(); err != nil {
			return err
		}
		if issued {
			checkpoint := *state.OriginIssued
			checkpoint.Reference = reference
			state.OriginIssued = &checkpoint
		} else {
			state.Origin = &reference
		}
		state.recordUnconfirmed = true
		raw, err := json.Marshal(state)
		if err != nil {
			return err
		}
		result, err := journal.Append(ctx, raw)
		state.recordUnconfirmed = !result.Appended || !result.Durable
		out.TargetWrites = out.TargetWrites || result.Appended || result.RecoveryRequired
		if err != nil {
			return err
		}
		if !result.Appended || !result.Durable {
			return safeio.ErrChanged
		}
		if hooks != nil && hooks.phase != nil {
			name := "origin-prospective"
			if reference.Confirmed {
				name = "origin-confirmed"
			}
			if issued {
				name = "origin-issued-confirmed"
			}
			if err := hooks.phase(name); err != nil {
				return err
			}
		}
		return checkHome()
	}
	if originLease != nil {
		writes, err := originLease.Confirm(ctx, func(reference WindowsCurrentOriginReference) error {
			return appendOrigin(reference, state.OriginIssued != nil)
		})
		out.TargetWrites = out.TargetWrites || writes
		if err != nil {
			return returned, err
		}
		if state.OriginIssued != nil && (state.Origin == nil || !state.Origin.Confirmed) {
			observe := func(reference WindowsCurrentOriginReference) error { return appendOrigin(reference, false) }
			if state.Origin == nil {
				err = sealWindowsCurrentOrigin(func() error { return originLease.Check(ctx) }, originLease.ref, observe)
			} else {
				err = observe(originLease.ref)
			}
			if err != nil {
				return returned, err
			}
			if err := originLease.Check(ctx); err != nil {
				return returned, err
			}
		}
	}
	check := func() error {
		if err := checkHome(); err != nil {
			return err
		}
		if originLease != nil {
			return originLease.Check(ctx)
		}
		return nil
	}
	if state.Pending == nil && !bootstrap {
		_, receipt, err := InspectContext(ctx, s.Path())
		if err != nil {
			return returned, err
		}
		if keepCurrent && receipt.ManifestSHA256 != expected {
			return returned, errBootstrapReleaseChange
		}
	}
	save := func(name string) (safeio.ControlJournalOutcome, error) {
		if err := check(); err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		if err := checkWindowsCurrentPending(ctx, s, publication, state, bundle); err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		raw, err := json.Marshal(state)
		if err != nil {
			return safeio.ControlJournalOutcome{}, err
		}
		out, err := journal.Append(ctx, raw)
		if err != nil {
			return out, err
		}
		if hooks != nil && hooks.phase != nil {
			return out, hooks.phase(name)
		}
		return out, ctx.Err()
	}
	priorWrites := out.TargetWrites
	out, err = applyWindowsCurrentStore(ctx, s, bundle, &state, save, func() error {
		if err := check(); err != nil {
			return err
		}
		if beforeActivate != nil {
			if err := beforeActivate(); err != nil {
				return err
			}
		}
		return check()
	})
	out.TargetWrites = out.TargetWrites || priorWrites
	if err != nil {
		return returned, err
	}
	repeated := out.Phase == "already-current-no-barriers"
	if err := check(); err != nil {
		return returned, err
	}
	if _, _, err := InspectContext(ctx, s.Path()); err != nil {
		return returned, err
	}
	if repeated {
		returned.Status = "already-installed"
	} else if initial {
		returned.Status = "installed"
	} else {
		returned.Status = "updated"
	}
	return returned, nil
}

package installmachine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"reflect"
)

const windowsRuntimeOwnerFormat = "tenetora-runtime-windows-owner-v1"
const runtimeCopyIntentFormat = "tenetora-runtime-copy-intent-v1"

type runtimeBundleIdentity struct {
	Version  string `json:"version"`
	Manifest string `json:"manifest_sha256"`
	Source   string `json:"source_sha256"`
	Binary   string `json:"binary_sha256"`
}

func runtimeBundle(b nativeinstall.Bundle) runtimeBundleIdentity {
	return runtimeBundleIdentity{b.Manifest.Version, b.ManifestSHA256, b.Manifest.SourceSHA256, b.BinaryFile.SHA256}
}

type runtimeCopyIntent struct {
	Format      string                   `json:"format"`
	Home        string                   `json:"home"`
	Fingerprint string                   `json:"fingerprint"`
	Target      installcoord.TargetFacts `json:"target"`
	Desired     runtimeBundleIdentity    `json:"desired"`
	KeepCurrent bool                     `json:"keep_current"`
}
type runtimeCopyBefore struct {
	Format    string                               `json:"format"`
	Installed runtimeBundleIdentity                `json:"installed"`
	Receipt   runtimeCopyReceipt                   `json:"receipt"`
	Native    safeio.WindowsStoreBeforePublication `json:"native"`
}

// A Before snapshot preserves the inspected derived relation. The product
// receipt's wire marshaler intentionally omits those fields for V3 receipts.
type runtimeCopyReceipt nativeinstall.Receipt

func (b runtimeCopyBefore) nativeOriginal(prepared ...*safeio.WindowsPreparedPublication) nativeinstall.WindowsCopyBeforeResume {
	var extension *safeio.WindowsPreparedPublication
	if len(prepared) == 1 {
		extension = prepared[0]
	}
	return nativeinstall.WindowsCopyBeforeResume{Prepared: extension, Before: b.Native, Receipt: nativeinstall.Receipt(b.Receipt), Installed: nativeinstall.WindowsCopyInstalled{Version: b.Installed.Version, ManifestSHA256: b.Installed.Manifest, SourceSHA256: b.Installed.Source, BinarySHA256: b.Installed.Binary}}
}

type windowsRuntimeOwnerRef struct {
	Format   string                   `json:"format"`
	Home     string                   `json:"home"`
	ParentID string                   `json:"parent_id"`
	Journal  windowsHandoffJournalRef `json:"journal"`
}
type runtimeNativeIssued struct {
	Format      string                                    `json:"format"`
	Operation   string                                    `json:"operation"`
	Publication safeio.WindowsStoreTransactionPublication `json:"publication"`
	Record      []byte                                    `json:"record"`
}
type runtimeFinalIssued struct {
	Format      string                              `json:"format"`
	Operation   string                              `json:"operation"`
	Publication safeio.WindowsStoreFinalPublication `json:"publication"`
}
type runtimeHandoffIssued struct {
	Format      string                           `json:"format"`
	Operation   string                           `json:"operation"`
	Publication safeio.WindowsHandoffPublication `json:"publication"`
}
type runtimeHandoffGranted struct {
	Format      string                           `json:"format"`
	Publication safeio.WindowsHandoffPublication `json:"publication"`
	Child       safeio.WindowsHandoffProcess     `json:"child"`
}
type runtimeHandoffSettled struct {
	Format      string                           `json:"format"`
	Publication safeio.WindowsHandoffPublication `json:"publication"`
	SpentNS     int64                            `json:"spent_ns"`
}

func runtimeCopyDomain() journalIntentDomain {
	return journalIntentDomain{decodeIntent: func(r *restartJournal, raw []byte) error {
		var intent runtimeCopyIntent
		if err := strictjson.Decode(raw, &intent); err != nil {
			return err
		}
		canonical, err := installregistry.NormalizePath(intent.Home, "")
		if err != nil || intent.Format != runtimeCopyIntentFormat || canonical != intent.Home || intent.Fingerprint != digest([]byte(canonical)) || !intent.Target.Present || intent.Target.Path != canonical || intent.Target.TargetID == "" || !validRuntimeBundle(intent.Desired) {
			return errors.Join(ErrRecovery, err)
		}
		r.domainIntent = intent
		return nil
	}}
}
func validRuntimeBundle(b runtimeBundleIdentity) bool {
	return b.Version != "" && len(b.Manifest) == 64 && len(b.Source) == 64 && len(b.Binary) == 64
}
func runtimePrefix(lease *installcoord.Lease) string { return "runtime-" + lease.ControlPrefix() }
func RuntimePendingUnderLease(ctx context.Context, lease *installcoord.Lease) (bool, error) {
	return runtimePendingUnderLease(ctx, lease)
}

func runtimePendingUnderLease(ctx context.Context, lease *installcoord.Lease) (bool, error) {
	selected, err := selectJournalForDomain(ctx, lease.ControlStore(), runtimePrefix(lease), lease.CheckControlPath, runtimeCopyDomain())
	return selected != nil, errors.Join(err, selected.close())
}
func requireNoRuntimePending(ctx context.Context, lease *installcoord.Lease) error {
	pending, err := runtimePendingUnderLease(ctx, lease)
	if pending || err != nil {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}

type runtimeOwnerSelection struct {
	reference   windowsRuntimeOwnerRef
	observation *installcoord.ControlObservation
	store       *safeio.Store
	state       *safeio.MetadataVersion
	selected    *restartJournal
	intent      runtimeCopyIntent
	before      runtimeCopyBefore
}

func (s *runtimeOwnerSelection) close() error {
	var err error
	if s.selected != nil {
		err = s.selected.close()
	}
	if s.state != nil {
		err = errors.Join(err, s.state.Close())
	}
	if s.store != nil {
		err = errors.Join(err, s.store.Close())
	}
	if s.observation != nil {
		err = errors.Join(err, s.observation.Close())
	}
	return err
}
func (s *runtimeOwnerSelection) check(ctx context.Context) error {
	return errors.Join(s.observation.Check(ctx), s.state.CheckDirectory(ctx, s.store, "state/go-v1/release-store"), s.selected.journal.check(ctx))
}
func selectRuntimeOwner(ctx context.Context, home string, raw json.RawMessage, fingerprint, rootID, stateID, workerSHA string, active bool) (result *runtimeOwnerSelection, returned error) {
	value := &runtimeOwnerSelection{}
	defer func() {
		if result == nil {
			returned = errors.Join(returned, value.close())
		}
	}()
	if err := strictjson.DecodeBounded(raw, &value.reference, 32768); err != nil {
		return nil, err
	}
	canonical, err := installregistry.NormalizePath(home, "")
	if err != nil || value.reference.Format != windowsRuntimeOwnerFormat || canonical != value.reference.Home || fingerprint != digest([]byte(canonical)) {
		return nil, errors.Join(ErrRecovery, err)
	}
	value.observation, err = installcoord.ObserveExistingControl(ctx, canonical)
	if err != nil {
		return nil, err
	}
	o := value.observation
	if value.reference.ParentID != o.ParentID() || value.reference.Journal.Prefix != "runtime-"+o.Prefix() || rootID != o.TargetID() {
		return nil, ErrRecovery
	}
	value.store, err = safeio.OpenInput(canonical)
	if err != nil {
		return nil, err
	}
	value.state, err = value.store.SelectMetadata(ctx, "state/go-v1/release-store", safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	facts, err := value.state.Facts()
	if err != nil || facts.NativeID != stateID || facts.Kind != "directory" {
		return nil, errors.Join(ErrRecovery, err)
	}
	value.selected, err = readOriginalTypedHandoffJournal(ctx, o, value.reference.Journal, active, runtimeCopyDomain())
	if err != nil {
		return nil, err
	}
	intent, ok := value.selected.domainIntent.(runtimeCopyIntent)
	if !ok || intent.Home != canonical || intent.Target.TargetID != rootID || intent.Desired.Binary != workerSHA {
		return nil, ErrRecovery
	}
	value.intent = intent
	j := value.selected.journal
	if len(j.snapshots) != 1 || j.snapshots[0].Key != "runtime-before" || j.snapshots[0].Kind != "runtime-copy" {
		return nil, ErrRecovery
	}
	if err := readHandoffOwnerSnapshot(ctx, value.selected, 0, &value.before); err != nil {
		return nil, err
	}
	if value.before.Format != runtimeCopyIntentFormat || value.before.Native.Format != "tenetora-windows-copy-before-v3" || value.before.Native.Home != fingerprint || value.before.Native.Directories[0].ID != rootID || value.before.Native.Directories[3].ID != stateID || !validRuntimeBundle(value.before.Installed) {
		return nil, ErrRecovery
	}
	if value.before.Receipt.Format != nativeinstall.ReceiptFormatV2 && value.before.Receipt.Format != nativeinstall.ReceiptFormatV3 {
		return nil, ErrRecovery
	}
	if value.before.Receipt.ManifestSHA256 != value.before.Installed.Manifest || value.before.Receipt.ReleaseID != value.before.Installed.Version+"-"+value.before.Installed.Manifest || value.before.Receipt.Launcher.Kind != "copy-exe" || value.before.Receipt.Launcher.Path != "bin/tenetora.exe" || value.before.Receipt.Launcher.Target != "releases/"+value.before.Receipt.ReleaseID+"/bin/tenetora.exe" || value.before.Receipt.Launcher.SHA256 != value.before.Installed.Binary || value.before.Receipt.Launcher.Mode != 0700 {
		return nil, ErrRecovery
	}
	_, _, release, err := runtimeIssuedState(ctx, value.selected)
	if err != nil {
		return nil, err
	}
	if err := value.store.CheckWindowsBeforeReleaseInventory(ctx, value.before.Native, release); err != nil {
		return nil, fmt.Errorf("original immutable Before: %w", err)
	}
	if _, err := checkRuntimePreparedSelection(ctx, value); err != nil {
		return nil, err
	}
	if err := value.check(ctx); err != nil {
		return nil, err
	}
	return value, nil
}
func runtimePublicEvent(ctx context.Context, s *runtimeOwnerSelection, event machineEvent) error {
	name := s.selected.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
	proof, ok := s.selected.publications[name]
	if !ok {
		return ErrRecovery
	}
	return s.observation.Store().CheckPublication(ctx, proof)
}
func runtimeNativeRecord(ctx context.Context, s *runtimeOwnerSelection, p safeio.WindowsStoreTransactionPublication) (runtimeNativeIssued, error) {
	var issued runtimeNativeIssued
	count := 0
	for _, event := range s.selected.events {
		if event.Phase != "runtime-native-issued" {
			continue
		}
		var actual runtimeNativeIssued
		if err := strictjson.DecodeBounded(event.Facts, &actual, MaxUpgradeResultBytes); err != nil {
			return issued, err
		}
		if actual.Format != windowsRuntimeOwnerFormat || actual.Operation != s.selected.journal.id || actual.Publication != p || p.ManifestSHA256 != s.intent.Desired.Manifest || p.ReleaseID != s.intent.Desired.Version+"-"+s.intent.Desired.Manifest {
			return issued, ErrRecovery
		}
		if err := safeio.ValidateWindowsStoreTransactionPublication(p, actual.Record); err != nil {
			return issued, err
		}
		if err := runtimePublicEvent(ctx, s, event); err != nil {
			return issued, err
		}
		issued = actual
		count++
	}
	if count != 1 {
		return issued, ErrRecovery
	}
	return issued, s.check(ctx)
}
func VerifyWindowsRuntimeNative(ctx context.Context, home string, raw json.RawMessage, p safeio.WindowsStoreTransactionPublication) (returned error) {
	s, err := selectRuntimeOwner(ctx, home, raw, p.Home, p.RootID, p.StateID, p.WorkerSHA256, true)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	issued, err := runtimeNativeRecord(ctx, s, p)
	if err != nil {
		return err
	}
	_, _, release, err := runtimeIssuedState(ctx, s.selected)
	if err != nil {
		return err
	}
	_, _, pending, err := s.store.WindowsStorePendingIdentity(ctx)
	if err != nil {
		return err
	}
	if pending {
		if err := nativeinstall.CheckWindowsCopyRecordedProposalInventory(ctx, s.store, s.before.Native, nativeinstall.Receipt(s.before.Receipt), s.intent.Desired.Version, release, p, issued.Record); err != nil {
			return err
		}
	} else {
		_, final, _, err := runtimeIssuedState(ctx, s.selected)
		if err != nil || final == nil || final.Publication.Transaction != p {
			return errors.Join(ErrRecovery, err)
		}
	}
	return s.check(ctx)
}
func runtimeFinalRecord(ctx context.Context, s *runtimeOwnerSelection, p safeio.WindowsStoreFinalPublication) (bool, error) {
	native, err := runtimeNativeRecord(ctx, s, p.Transaction)
	if err != nil {
		return false, err
	}
	if err := safeio.ValidateWindowsStoreFinalPublication(p, native.Record); err != nil {
		return false, err
	}
	count := 0
	for _, event := range s.selected.events {
		if event.Phase != "runtime-final-issued" {
			continue
		}
		var actual runtimeFinalIssued
		if err := strictjson.DecodeBounded(event.Facts, &actual, MaxUpgradeResultBytes); err != nil {
			return false, err
		}
		if actual.Format != windowsRuntimeOwnerFormat || actual.Operation != s.selected.journal.id || actual.Publication != p {
			return false, ErrRecovery
		}
		if err := runtimePublicEvent(ctx, s, event); err != nil {
			return false, err
		}
		count++
	}
	if count > 1 {
		return false, ErrRecovery
	}
	return count == 1, s.check(ctx)
}
func VerifyWindowsRuntimeFinal(ctx context.Context, home string, raw json.RawMessage, p safeio.WindowsStoreFinalPublication) (returned error) {
	s, err := selectRuntimeOwner(ctx, home, raw, p.Transaction.Home, p.Transaction.RootID, p.Transaction.StateID, p.Transaction.WorkerSHA256, true)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, s.close()) }()
	found, err := runtimeFinalRecord(ctx, s, p)
	if !found || err != nil {
		return errors.Join(ErrRecovery, err)
	}
	return s.check(ctx)
}
func recordRuntimeFinal(ctx context.Context, home string, raw json.RawMessage, j *machineJournal, check func(context.Context) error, proof *safeio.WindowsStoreFinalProof) (returned error) {
	if err := check(ctx); err != nil {
		return err
	}
	p, err := proof.Publication(ctx)
	if err != nil {
		return err
	}
	s, err := selectRuntimeOwner(ctx, home, raw, p.Transaction.Home, p.Transaction.RootID, p.Transaction.StateID, p.Transaction.WorkerSHA256, true)
	if err != nil {
		return err
	}
	ref, err := windowsOriginalJournalRef(j)
	valid := errors.Join(err, s.check(ctx))
	if !reflect.DeepEqual(ref, s.reference.Journal) {
		valid = errors.Join(valid, ErrRecovery)
	}
	found, err := runtimeFinalRecord(ctx, s, p)
	valid = errors.Join(valid, err)
	if s.selected.terminalProposal != nil {
		valid = errors.Join(valid, ErrRecovery)
	}
	pending, err := j.store.PendingFixedPublication(ctx, j.slotName)
	if pending || err != nil {
		valid = errors.Join(valid, ErrRecovery, err)
	}
	for _, publication := range s.selected.publications {
		valid = errors.Join(valid, j.store.CheckPublication(ctx, publication))
	}
	valid = errors.Join(valid, s.close())
	if valid != nil {
		return valid
	}
	if err := errors.Join(check(ctx), proof.Check(ctx)); err != nil {
		return err
	}
	if !found {
		if err := j.append(ctx, "runtime-final-issued", runtimeFinalIssued{windowsRuntimeOwnerFormat, j.id, p}); err != nil {
			return err
		}
	}
	return errors.Join(check(ctx), proof.Check(ctx))
}

// The outer runtime coordinator retains this source through the entire writer.
type runtimeCopyOperation struct {
	home        string
	intent      runtimeCopyIntent
	before      runtimeCopyBefore
	journal     *machineJournal
	selected    *restartJournal
	lease       *installcoord.Lease
	source      *installunit.MachineUpgradeSource
	checkBefore func(context.Context) error
	prepared    *safeio.WindowsPreparedPublication
	controller  *safeio.WindowsReleaseStoreController
	original    *nativeinstall.WindowsStoreOriginal
	release     *safeio.WindowsImmutableReleaseProof
	raw         json.RawMessage
}

func (s *runtimeCopyOperation) check(ctx context.Context) error {
	return errors.Join(s.lease.Check(ctx), s.source.Check(ctx), s.journal.check(ctx))
}
func (s *runtimeCopyOperation) reference(ctx context.Context) error {
	ref, err := windowsOriginalJournalRef(s.journal)
	if err != nil {
		return err
	}
	metadata, err := s.lease.ControlStore().SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	facts, err := metadata.Facts()
	err = errors.Join(err, metadata.Close())
	if err != nil {
		return err
	}
	s.raw, err = json.Marshal(windowsRuntimeOwnerRef{windowsRuntimeOwnerFormat, s.home, facts.NativeID, ref})
	return err
}
func (s *runtimeCopyOperation) authority(ctx context.Context, creator bool) (context.Context, error) {
	a := safeio.WindowsStoreTransactionAuthority{Verify: func(ctx context.Context, p safeio.WindowsStoreTransactionPublication) error {
		return VerifyWindowsRuntimeNative(ctx, s.home, s.raw, p)
	}, VerifyFinal: func(ctx context.Context, p safeio.WindowsStoreFinalPublication) error {
		return VerifyWindowsRuntimeFinal(ctx, s.home, s.raw, p)
	}, IssueFinal: func(ctx context.Context, p *safeio.WindowsStoreFinalProof) error {
		return recordRuntimeFinal(ctx, s.home, s.raw, s.journal, s.check, p)
	}}
	if creator {
		a.Issue = func(ctx context.Context, p safeio.WindowsStoreTransactionPublication, raw json.RawMessage) error {
			if err := s.check(ctx); err != nil {
				return err
			}
			if s.checkBefore == nil || s.controller == nil {
				return ErrRecovery
			}
			if err := s.controller.CheckBeforeWithPrepared(ctx, s.before.Native, s.prepared); err != nil {
				return err
			}
			if err := s.checkBefore(ctx); err != nil {
				return err
			}
			if s.original == nil {
				return ErrRecovery
			}
			if err := s.original.Store.CheckWindowsBeforeReleaseInventory(ctx, s.before.Native, s.release); err != nil {
				return err
			}
			if err := safeio.ValidateWindowsStoreTransactionPublication(p, raw); err != nil {
				return err
			}
			if p.Home != s.intent.Fingerprint || p.RootID != s.intent.Target.TargetID || p.StateID != s.before.Native.Directories[3].ID || p.ManifestSHA256 != s.intent.Desired.Manifest || p.WorkerSHA256 != s.intent.Desired.Binary {
				return ErrRecovery
			}
			if err := s.journal.append(ctx, "runtime-native-issued", runtimeNativeIssued{windowsRuntimeOwnerFormat, s.journal.id, p, bytes.Clone(raw)}); err != nil {
				return err
			}
			if err := nativeinstall.CheckWindowsCopyProposalInventory(ctx, *s.original, s.release, p, raw); err != nil {
				return err
			}
			return s.check(ctx)
		}
	}
	ctx, err := safeio.WithWindowsStoreTransactionAuthority(ctx, a)
	if err != nil {
		return ctx, err
	}
	preparedAuthority := safeio.WindowsPreparedAuthority{Verify: func(ctx context.Context, p safeio.WindowsPreparedPublication) error {
		return VerifyWindowsRuntimePrepared(ctx, s.home, s.raw, p, s.before.Native.Directories[3].ID, s.intent.Desired.Binary)
	}}
	if creator {
		if s.original == nil || s.controller == nil {
			return ctx, ErrRecovery
		}
		preparedAuthority.Controller = s.controller
		preparedAuthority.Previous = s.original.Previous
		preparedAuthority.Before = s.before.Native
		preparedAuthority.Issue = s.issuePrepared
	}
	ctx, err = safeio.WithWindowsPreparedAuthority(ctx, preparedAuthority)
	if err != nil {
		return ctx, err
	}
	return runtimeHandoffAuthority(ctx, s)
}

func WindowsRuntimeOwnerFormatForDispatch() string { return windowsRuntimeOwnerFormat }

package installmachine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"reflect"
)

type windowsNativeTransactionIssued struct {
	Format      string                                    `json:"format"`
	Application string                                    `json:"application"`
	Reservation string                                    `json:"reservation"`
	Manifest    string                                    `json:"manifest"`
	Publication safeio.WindowsStoreTransactionPublication `json:"publication"`
	// Encode the exact original record as bytes; JSON reformatting is not identity.
	Record []byte `json:"record"`
}
type windowsNativeFinalIssued struct {
	Format      string                              `json:"format"`
	Application string                              `json:"application"`
	Reservation string                              `json:"reservation"`
	Manifest    string                              `json:"manifest"`
	Publication safeio.WindowsStoreFinalPublication `json:"publication"`
}

func machineNativeTransactionAuthority(home string, raw json.RawMessage, j *machineJournal, qualify func(context.Context) error) safeio.WindowsStoreTransactionAuthority {
	reference := bytes.Clone(raw)
	return safeio.WindowsStoreTransactionAuthority{
		Issue: func(ctx context.Context, p safeio.WindowsStoreTransactionPublication, record json.RawMessage) (returned error) {
			if err := safeio.ValidateWindowsStoreTransactionPublication(p, record); err != nil {
				return err
			}
			if err := qualify(ctx); err != nil {
				return err
			}
			owner, err := selectWindowsMachineOwner(ctx, home, reference, p.Home, p.RootID, p.StateID, p.WorkerSHA256, true)
			if err != nil {
				return err
			}
			// Releasing this observer does not release the original creator j, source,
			// reservation or coordinator lease retained by the parent.
			checkErr := owner.check(ctx)
			if owner.application.journal.id != j.id || p.ManifestSHA256 != owner.identity.TargetManifest || p.ReleaseID != owner.identity.TargetVersion+"-"+owner.identity.TargetManifest {
				checkErr = errors.Join(checkErr, ErrRecovery)
			}
			for _, event := range owner.application.events {
				if event.Phase == "windows-native-transaction-issued" {
					checkErr = errors.Join(checkErr, ErrRecovery)
				}
			}
			issue := windowsNativeTransactionIssued{windowsHandoffOwnerFormat, j.id, owner.reservation.journal.id, owner.grant.Manifest, p, bytes.Clone(record)}
			if err := errors.Join(checkErr, owner.close()); err != nil {
				return err
			}
			if err := qualify(ctx); err != nil {
				return err
			}
			if err := j.append(ctx, "windows-native-transaction-issued", issue); err != nil {
				return err
			}
			return errors.Join(j.check(ctx), qualify(ctx))
		}, Verify: func(ctx context.Context, p safeio.WindowsStoreTransactionPublication) error {
			return VerifyWindowsStoreTransactionOwner(ctx, home, reference, p)
		}, IssueFinal: func(ctx context.Context, proof *safeio.WindowsStoreFinalProof) error {
			return recordWindowsNativeFinal(ctx, home, reference, j, qualify, proof)
		}, VerifyFinal: func(ctx context.Context, p safeio.WindowsStoreFinalPublication) error {
			return VerifyWindowsFinalOwner(ctx, home, reference, p)
		}}
}

// The supplied proof describes the lower layer's actual held record. This
// observer compares it to original issuance without reopening that pathname.

func VerifyWindowsStoreTransactionOwner(ctx context.Context, home string, raw json.RawMessage, p safeio.WindowsStoreTransactionPublication) (returned error) {
	owner, err := selectWindowsMachineOwner(ctx, home, raw, p.Home, p.RootID, p.StateID, p.WorkerSHA256, true)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	_, err = readWindowsNativeIssue(ctx, owner, p)
	return errors.Join(err, owner.check(ctx))
}
func readWindowsNativeIssue(ctx context.Context, owner *windowsMachineOwnerSelection, p safeio.WindowsStoreTransactionPublication) (windowsNativeTransactionIssued, error) {
	var result windowsNativeTransactionIssued
	matched := 0
	for _, event := range owner.application.events {
		if event.Phase != "windows-native-transaction-issued" {
			continue
		}
		var issued windowsNativeTransactionIssued
		if err := strictjson.DecodeBounded(event.Facts, &issued, MaxUpgradeResultBytes); err != nil {
			return result, err
		}
		if issued.Format != windowsHandoffOwnerFormat || issued.Application != owner.application.journal.id || issued.Reservation != owner.reservation.journal.id || issued.Manifest != owner.grant.Manifest || issued.Publication != p || p.ManifestSHA256 != owner.identity.TargetManifest || p.ReleaseID != owner.identity.TargetVersion+"-"+owner.identity.TargetManifest {
			return result, ErrRecovery
		}
		if err := safeio.ValidateWindowsStoreTransactionPublication(p, issued.Record); err != nil {
			return result, err
		}
		name := owner.application.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
		publication, ok := owner.application.publications[name]
		if !ok {
			return result, ErrRecovery
		}
		if err := owner.observation.Store().CheckPublication(ctx, publication); err != nil {
			return result, err
		}
		matched++
		result = issued
	}
	if matched != 1 {
		return result, ErrRecovery
	}
	return result, owner.check(ctx)
}
func readWindowsFinalIssue(ctx context.Context, owner *windowsMachineOwnerSelection, p safeio.WindowsStoreFinalPublication) (bool, error) {
	native, err := readWindowsNativeIssue(ctx, owner, p.Transaction)
	if err != nil {
		return false, err
	}
	if err := safeio.ValidateWindowsStoreFinalPublication(p, native.Record); err != nil {
		return false, err
	}
	matched := 0
	for _, event := range owner.application.events {
		if event.Phase != "windows-native-final-issued" {
			continue
		}
		var issued windowsNativeFinalIssued
		if err := strictjson.DecodeBounded(event.Facts, &issued, MaxUpgradeResultBytes); err != nil {
			return false, err
		}
		if issued.Format != windowsHandoffOwnerFormat || issued.Application != owner.application.journal.id || issued.Reservation != owner.reservation.journal.id || issued.Manifest != owner.grant.Manifest || issued.Publication != p {
			return false, ErrRecovery
		}
		name := owner.application.journal.recordPath(fmt.Sprintf("event-%08d.json", event.Sequence))
		publication, ok := owner.application.publications[name]
		if !ok {
			return false, ErrRecovery
		}
		if err := owner.observation.Store().CheckPublication(ctx, publication); err != nil {
			return false, err
		}
		matched++
	}
	if matched > 1 {
		return false, ErrRecovery
	}
	return matched == 1, owner.check(ctx)
}
func VerifyWindowsFinalOwner(ctx context.Context, home string, raw json.RawMessage, p safeio.WindowsStoreFinalPublication) (returned error) {
	owner, err := selectWindowsMachineOwner(ctx, home, raw, p.Transaction.Home, p.Transaction.RootID, p.Transaction.StateID, p.Transaction.WorkerSHA256, true)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	found, err := readWindowsFinalIssue(ctx, owner, p)
	if err != nil || !found {
		return errors.Join(ErrRecovery, err)
	}
	return owner.check(ctx)
}
func recordWindowsNativeFinal(ctx context.Context, home string, raw json.RawMessage, j *machineJournal, qualify func(context.Context) error, proof *safeio.WindowsStoreFinalProof) (returned error) {
	if err := qualify(ctx); err != nil {
		return err
	}
	publication, err := proof.Publication(ctx)
	if err != nil {
		return err
	}
	owner, err := selectWindowsMachineOwner(ctx, home, raw, publication.Transaction.Home, publication.Transaction.RootID, publication.Transaction.StateID, publication.Transaction.WorkerSHA256, true)
	if err != nil {
		return err
	}
	ref, refErr := windowsOriginalJournalRef(j)
	checkErr := errors.Join(refErr, owner.check(ctx))
	if !reflect.DeepEqual(ref, owner.reference.Application) {
		checkErr = errors.Join(checkErr, ErrRecovery)
	}
	found, checkFinalErr := readWindowsFinalIssue(ctx, owner, publication)
	checkErr = errors.Join(checkErr, checkFinalErr)
	for _, reader := range []*restartJournal{owner.application, owner.reservation} {
		if reader.terminalProposal != nil {
			checkErr = errors.Join(checkErr, ErrRecovery)
		}
		pending, err := reader.journal.store.PendingFixedPublication(ctx, reader.journal.slotName)
		if err != nil || pending {
			checkErr = errors.Join(checkErr, ErrRecovery, err)
		}
		for _, p := range reader.publications {
			checkErr = errors.Join(checkErr, reader.journal.store.CheckPublication(ctx, p))
		}
	}
	issue := windowsNativeFinalIssued{windowsHandoffOwnerFormat, j.id, owner.reservation.journal.id, owner.grant.Manifest, publication}
	if err := errors.Join(checkErr, owner.close()); err != nil {
		return err
	}
	if err := errors.Join(j.check(ctx), qualify(ctx), proof.Check(ctx)); err != nil {
		return err
	}
	if !found {
		if err := j.append(ctx, "windows-native-final-issued", issue); err != nil {
			return err
		}
	}
	return errors.Join(j.check(ctx), qualify(ctx), proof.Check(ctx))
}

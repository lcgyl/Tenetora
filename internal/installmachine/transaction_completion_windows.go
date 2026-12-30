package installmachine

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"reflect"
)

// An original native issuance chooses this branch. Absence of a transaction
// never grants permission to manufacture a second operation or final witness.
func confirmWindowsUpgradeFinal(ctx context.Context, j *machineJournal, reservation *upgradeReservation, request Request, grant upgradeActivationGrant) (result nativeinstall.Result, handled bool, returned error) {
	var known *nativeinstall.StoreOutcome
	if request.upgrade.nativeCompletion != nil && request.upgrade.nativeCompletion.StoreOutcome != nil {
		snapshot := *request.upgrade.nativeCompletion.StoreOutcome
		known = &snapshot
		result = *request.upgrade.nativeCompletion
		copy := snapshot
		result.StoreOutcome = &copy
	}
	defer func() {
		if known != nil {
			if result.StoreOutcome == nil {
				copy := *known
				result.StoreOutcome = &copy
			} else {
				result.StoreOutcome.SourceVerified = result.StoreOutcome.SourceVerified || known.SourceVerified
				result.StoreOutcome.TargetWrites = result.StoreOutcome.TargetWrites || known.TargetWrites
				result.StoreOutcome.ReleasePublished = result.StoreOutcome.ReleasePublished || known.ReleasePublished
				result.StoreOutcome.Published = result.StoreOutcome.Published || known.Published
				result.StoreOutcome.Committed = result.StoreOutcome.Committed || known.Committed
			}
		}
		if returned != nil && result.StoreOutcome != nil {
			result.StoreOutcome.Durable = false
			result.StoreOutcome.RecoveryRequired = true
		}
	}()
	if reservation.identity.Fresh {
		return result, false, nil
	}
	home, raw, err := windowsUpgradeOwnerReference(ctx, j, reservation, request)
	if err != nil {
		return result, true, err
	}
	var reference windowsMachineHandoffRef
	if err := strictjson.DecodeBounded(raw, &reference, 32768); err != nil {
		return result, true, err
	}
	observation, err := installcoord.ObserveExistingControl(ctx, home)
	if err != nil {
		return result, true, err
	}
	defer func() { returned = errors.Join(returned, observation.Check(ctx), observation.Close()) }()
	selected, err := readOriginalHandoffJournal(ctx, observation, reference.Application, true)
	if err != nil {
		return result, true, err
	}
	defer func() { returned = errors.Join(returned, selected.journal.check(ctx), selected.close()) }()
	original, err := windowsOriginalJournalRef(j)
	if err != nil || !reflect.DeepEqual(original, reference.Application) {
		return result, true, errors.Join(ErrRecovery, err)
	}
	var native *windowsNativeTransactionIssued
	var final *windowsNativeFinalIssued
	for _, event := range selected.events {
		switch event.Phase {
		case "windows-native-transaction-issued":
			if native != nil {
				return result, true, ErrRecovery
			}
			var issued windowsNativeTransactionIssued
			if err := strictjson.DecodeBounded(event.Facts, &issued, MaxUpgradeResultBytes); err != nil {
				return result, true, err
			}
			native = &issued
		case "windows-native-final-issued":
			if final != nil {
				return result, true, ErrRecovery
			}
			var issued windowsNativeFinalIssued
			if err := strictjson.DecodeBounded(event.Facts, &issued, MaxUpgradeResultBytes); err != nil {
				return result, true, err
			}
			final = &issued
		}
	}
	if native == nil {
		if request.upgrade.nativeCompletion != nil {
			return result, true, ErrRecovery
		}
		if final != nil {
			return result, true, ErrRecovery
		}
		return result, false, nil
	}
	store, err := safeio.Open(home)
	if err != nil {
		return result, true, err
	}
	_, _, pending, err := store.WindowsStorePendingIdentity(ctx)
	err = errors.Join(err, store.Close())
	if err != nil {
		return result, true, err
	}
	if pending {
		if request.upgrade.nativeCompletion != nil {
			return result, true, ErrRecovery
		}
		return result, false, nil
	}
	if final == nil || final.Publication.Transaction != native.Publication || final.Manifest != grant.Manifest {
		return result, true, ErrRecovery
	}
	if err := VerifyWindowsStoreTransactionOwner(ctx, home, raw, native.Publication); err != nil {
		return result, true, err
	}
	if err := VerifyWindowsFinalOwner(ctx, home, raw, final.Publication); err != nil {
		return result, true, err
	}
	if known == nil {
		snapshot := nativeinstall.StoreOutcome{SourceVerified: true, TargetWrites: true, ReleasePublished: true, Published: true, Committed: true, Durable: false, RecoveryRequired: true, Phase: "completion-original-final", RecoveryPath: nativeinstall.StoreTransactionPath}
		known = &snapshot
		result.StoreOutcome = &snapshot
		result.Status = "completion-unconfirmed"
		result.Version = reservation.identity.TargetVersion
		result.ReleaseID = native.Publication.ReleaseID
		result.StoreStatePath = nativeinstall.StoreStatePath
	}
	if err := request.upgrade.source.Check(ctx); err != nil {
		return result, true, err
	}
	result, err = nativeinstall.ConfirmWindowsStoreFinal(ctx, home, final.Publication, native.Record)
	if err != nil {
		return result, true, err
	}
	return result, true, checkUpgradeTerminal(ctx, reservation, request, grant)
}

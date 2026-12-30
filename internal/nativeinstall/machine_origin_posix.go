//go:build darwin || linux

package nativeinstall

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// CheckMachineActivationOrigin qualifies the original release or its exact
// target. A pending native transaction is admitted only for the same pair.
// Merely observing a source locator never resumes or creates a transaction.
func CheckMachineActivationOrigin(ctx context.Context, home, beforeManifest, desiredManifest string) (returned error) {
	if !digestPattern.MatchString(beforeManifest) || !digestPattern.MatchString(desiredManifest) {
		return safeio.ErrChanged
	}
	_, receipt, err := InspectContext(ctx, home)
	if err == nil {
		if receipt.ManifestSHA256 != beforeManifest && receipt.ManifestSHA256 != desiredManifest {
			return safeio.ErrChanged
		}
		return nil
	}
	if !errors.Is(err, ErrStorePending) {
		return err
	}
	store, err := safeio.Open(home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	raw, input, err := store.SelectInput(ctx, StoreTransactionPath, strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	transaction, err := decodePosixTransaction(raw)
	if err != nil {
		return err
	}
	original, err := storePointer(transaction.OldRelease)
	if err != nil || original.ManifestSHA256 != beforeManifest || transaction.Source.ManifestSHA256 != desiredManifest ||
		transaction.HomeFingerprint != store.Fingerprint() {
		return errors.Join(safeio.ErrChanged, err)
	}
	return input.Check(ctx, store, StoreTransactionPath)
}

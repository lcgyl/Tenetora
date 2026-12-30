//go:build windows

package nativeinstall

import (
	"context"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const windowsCurrentOriginReferenceFormat = "tenetora-windows-current-origin-reference-v1"

type windowsOriginPublisherKey struct{}
type windowsOriginObserver func(WindowsCurrentOriginReference) error
type windowsOriginPublisher struct {
	storeLock func(safeio.WindowsRetirementFile) error
	initial   func() *WindowsCurrentOriginCheckpoint
	bind      func(*WindowsCurrentOriginCheckpoint, func(WindowsCurrentOriginCheckpoint) error) (*FreshPublication, error)
	seal      func(WindowsCurrentOriginReference, windowsOriginObserver) error
	check     func(WindowsCurrentOriginReference) error
}

func windowsCurrentUnactivated(state windowsCurrentStoreState) bool {
	return state.Pending == nil && state.Current == nil && state.Bin == nil && state.Source == nil && len(state.History) == 0 && len(state.Releases) == 0 && (state.Origin != nil || state.OriginIssued != nil)
}

func validateWindowsOriginStoreLock(lock safeio.WindowsRetirementFile, root string) error {
	if lock.Path != StoreLockPath || lock.Links != 1 || lock.OriginalLinks != 1 || lock.NativeStep != 0 || lock.Size != 0 || lock.SHA256 != digest(nil) || len(lock.Parents) != 4 || lock.Parents[3].ID != root || !digestPattern.MatchString(lock.Security) {
		return safeio.ErrChanged
	}
	return nil
}

func sealWindowsCurrentOrigin(check func() error, reference WindowsCurrentOriginReference, observe windowsOriginObserver) error {
	if !reference.Confirmed || reference.Native == nil || reference.Before.Format == "" || observe == nil {
		return safeio.ErrChanged
	}
	if err := check(); err != nil {
		return err
	}
	prospective := reference
	prospective.Confirmed = false
	prospective.Native = nil
	if err := observe(prospective); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	if err := observe(reference); err != nil {
		return err
	}
	return check()
}

func withWindowsOriginPublisher(ctx context.Context, publisher windowsOriginPublisher) context.Context {
	return context.WithValue(ctx, windowsOriginPublisherKey{}, publisher)
}

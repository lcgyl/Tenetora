package nativeinstall

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// WindowsStoreOriginal is borrowed only while the SAME writer/controller,
// inspected Before, source and native lock remain live. The binder owns none.
type WindowsStoreOriginal struct {
	Store       *safeio.Store
	Previous    *safeio.WindowsReleaseStorePrevious
	Controller  *safeio.WindowsReleaseStoreController
	Installed   Bundle
	Receipt     Receipt
	Desired     Bundle
	Prepared    *safeio.WindowsPreparedPublication
	Before      safeio.WindowsStoreBeforePublication
	CheckBefore func(context.Context) error
}
type WindowsStoreOwnerHooks struct {
	Observe func(context.Context, *safeio.Store, Bundle) (context.Context, Result, bool, error)
	Bind    func(context.Context, WindowsStoreOriginal) (context.Context, error)
	Publish func(context.Context, *safeio.WindowsReleaseStoreController, safeio.WindowsReleaseStoreImage) (safeio.WindowsReleaseStoreOutcome, error)
}
type windowsStoreOwnerKey struct{}

func WithWindowsStoreOwner(ctx context.Context, h WindowsStoreOwnerHooks) (context.Context, error) {
	if h.Observe == nil || h.Bind == nil || h.Publish == nil || ctx.Value(windowsStoreOwnerKey{}) != nil {
		return ctx, safeio.ErrChanged
	}
	return context.WithValue(ctx, windowsStoreOwnerKey{}, h), nil
}

// Original typed copy recovery cannot re-route through a replacement receipt.
func InstallWindowsCopyOwned(ctx context.Context, source, home, expected string, keepCurrent bool) (Result, error) {
	if _, ok := ctx.Value(windowsStoreOwnerKey{}).(WindowsStoreOwnerHooks); !ok {
		return Result{}, errors.New("original runtime-copy owner required")
	}
	return installStoreWindowsWithPolicy(ctx, source, home, expected, nil, nil, keepCurrent)
}

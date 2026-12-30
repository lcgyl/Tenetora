package app

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
)

func installRuntimeSetup(ctx context.Context, source, home, manifest string, keepCurrent bool) (nativeinstall.Result, error) {
	homes := installregistry.Homes{RuntimeHome: home}
	return installmachine.InstallWindowsRuntimeOnly(ctx, homes, source, manifest, keepCurrent, func(callCtx context.Context, lease *installcoord.Lease) error {
		if legacyInstallBusy(callCtx, home) {
			return errors.New("an existing Python Tenetora installer is active for this home; wait for it to exit before reinstalling")
		}
		_, err := recoverRuntimeHintWithLease(callCtx, homes, lease)
		return err
	})
}

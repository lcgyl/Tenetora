//go:build !windows

package app

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
)

func installRuntimeSetup(ctx context.Context, source, home, manifest string, keepCurrent bool) (result nativeinstall.Result, returned error) {
	homes := installregistry.Homes{RuntimeHome: home}
	if _, err := recoverRuntimeHint(ctx, homes); err != nil {
		return result, err
	}
	returned = installmachine.WithStandaloneLease(ctx, homes, nil, func() error {
		if legacyInstallBusy(ctx, home) {
			return errors.New("an existing Python Tenetora installer is active for this home; wait for it to exit before reinstalling")
		}
		var err error
		if keepCurrent {
			result, err = nativeinstall.InstallInitialOrCurrent(ctx, source, home, manifest)
		} else {
			result, err = nativeinstall.Install(ctx, source, home, manifest)
		}
		return err
	})
	return result, returned
}

//go:build !windows

package installmachine

import (
	"context"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
)

func confirmWindowsUpgradeFinal(context.Context, *machineJournal, *upgradeReservation, Request, upgradeActivationGrant) (nativeinstall.Result, bool, error) {
	return nativeinstall.Result{}, false, nil
}

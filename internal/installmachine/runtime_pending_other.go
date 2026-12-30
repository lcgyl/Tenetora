//go:build !windows

package installmachine

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
)

func runtimePendingUnderLease(context.Context, *installcoord.Lease) (bool, error) { return false, nil }
func requireNoRuntimePending(context.Context, *installcoord.Lease) error          { return nil }

func runtimeOwnerForeignCheck(ctx context.Context, lease *installcoord.Lease) error {
	upgrade, err := readUpgradeReservation(ctx, lease)
	if err != nil || upgrade != nil {
		return errors.Join(ErrRecovery, err, upgrade.close())
	}
	selected, err := selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	if err != nil || selected != nil {
		return errors.Join(ErrRecovery, err, selected.close())
	}
	return lease.Check(ctx)
}

//go:build !windows

package installmachine

import "context"

func withUpgradeHandoffOwner(ctx context.Context, _ *machineJournal, _ *upgradeReservation, _ Request, _ upgradeActivationGrant) (context.Context, error) {
	return ctx, nil
}

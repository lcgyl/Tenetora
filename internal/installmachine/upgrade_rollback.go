package installmachine

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
)

// qualifyUpgradeRollback confirms the original program and its installed
// resources. It confers no authority to restore an older project state schema.
func qualifyUpgradeRollback(ctx context.Context, home string, reservation *upgradeReservation) error {
	observed, err := installownership.Inspect(ctx, installownership.Options{Home: home})
	if err != nil {
		return err
	}
	return errors.Join(reservation.checkOriginalRuntime(observed), observed.Close())
}

func settleCompensatedUpgrade(ctx context.Context, home string, reservation *upgradeReservation) error {
	j := reservation.selected.journal
	if _, _, err := j.decide(ctx, "compensated", func() error {
		return qualifyUpgradeRollback(ctx, home, reservation)
	}); err != nil {
		return err
	}
	return j.settle(ctx)
}

// resumeCompensatedReservation settles a known compensation interrupted after
// the reservation reached its terminal decision. It must not append another
// worker handoff to the already terminal operation.
func resumeCompensatedReservation(ctx context.Context, home string, lease *installcoord.Lease, reservation *upgradeReservation) (bool, error) {
	if reservation == nil || reservation.selected.terminalProposal == nil ||
		reservation.selected.terminalProposal.Decision != "compensated" {
		return false, nil
	}
	machine, err := selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	if err != nil || machine != nil {
		return false, errors.Join(ErrRecovery, err, machine.close())
	}
	if err := qualifyUpgradeRollback(ctx, home, reservation); err != nil {
		return false, err
	}
	if err := reservation.selected.ResumeControls(ctx); err != nil {
		return false, err
	}
	return true, reservation.selected.journal.settle(ctx)
}

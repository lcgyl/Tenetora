package installunit

import (
	"context"
	"errors"
)

// Persist only callback-observed facts still conditional on the selected
// controller. This does not recover a pending controller, select a later Before
// or continue compensation. A stale/pending/missing wire remains a refusal.
func (s *selected) preserveObservedJournal(ctx context.Context, o *operation) error {
	if o == nil || o.wire == nil || !o.wire.present || o.wire.version == nil {
		return ErrRecovery
	}
	if !o.removalObserved {
		return nil
	}
	if err := o.wire.version.Check(ctx, s.home, s.operationPath); err != nil {
		return err
	}
	iw, err := readWire(ctx, s.home, s.intentPath(o.ID))
	if err != nil {
		return err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, o.ID)
	if err != nil || digest(iw.raw) != o.IntentSHA256 {
		return errors.Join(ErrRecovery, err)
	}
	if err := s.operationIntent(o, i); err != nil {
		return err
	}
	if err := iw.version.Check(ctx, s.home, s.intentPath(o.ID)); err != nil {
		return err
	}
	return s.saveOperation(ctx, o)
}

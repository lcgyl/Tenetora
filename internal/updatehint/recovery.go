package updatehint

import (
	"context"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Pending observes only this hint's exact fixed-publication records. It does
// not create a home, state directories, locks, or attempt recovery.
func Pending(ctx context.Context, store *safeio.Store) (pending bool, returned error) {
	if store == nil {
		return false, ErrInvalid
	}
	s := &storage{store: store}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if err := s.selectDirectories(ctx, false); err != nil {
		if absent(err) {
			return false, nil
		}
		return false, err
	}
	pending, err := store.PendingFixedPublication(ctx, Path)
	if err != nil {
		return false, err
	}
	return pending, s.check(ctx)
}

// Recover settles only ordinary Go hint publication records while retaining
// the original existing private state directories and hint lock. A caller must
// authorize its mutating maintenance entry before invoking this operation.
func Recover(ctx context.Context, store *safeio.Store) (returned error) {
	pending, err := Pending(ctx, store)
	if err != nil || !pending {
		return err
	}
	s := &storage{store: store}
	defer func() { returned = errors.Join(returned, s.close()) }()
	if err := s.selectDirectories(ctx, false); err != nil {
		return err
	}
	if err := s.acquireLock(ctx, false); err != nil {
		return err
	}
	outcome, err := store.RecoverFixed(ctx, Path)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, recoverySelectionError(outcome)) }()
	if err := s.check(ctx); err != nil {
		return err
	}
	if pending, err := store.PendingFixedPublication(ctx, Path); err != nil || pending {
		return errors.Join(err, safeio.ErrFixedPending)
	}
	raw, selected, err := store.SelectInput(ctx, Path, MaxBytes, safeio.InputPrivateState)
	if selected != nil {
		defer func() { returned = errors.Join(returned, selected.Close()) }()
	}
	if err != nil {
		return err
	}
	if _, err := decode(raw); err != nil {
		return err
	}
	if err := s.check(ctx); err != nil {
		return err
	}
	return nil
}

// Ordinary SafeIO recovery can preserve a foreign public or captured object
// while aborting its own proposal. That must not become permission for this
// same advisory operation to select and overwrite the preserved object.
func recoverySelectionError(outcome safeio.FixedOutcome) error {
	if strings.Contains(outcome.Status, "foreign") || strings.HasPrefix(outcome.Status, "aborted") {
		return safeio.ErrChanged
	}
	return nil
}

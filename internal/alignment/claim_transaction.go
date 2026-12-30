package alignment

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type ClaimBindingRequest struct {
	ID, Attempt string
	Actor       Identity
	Expected    ClaimContext
}
type ClaimBindingValidator func(history.Snapshot, time.Time) error

// WithClaimBindings pins all mutable alignment authority, including the
// absence of an owned selectable task for an unbound claim. Callers own the
// claim lock first and may then acquire history in callback. The validator
// reuses production semantic binding with the caller's locked journal and
// actual candidate time; it never reacquires these locks in reverse order.
// Recording an acceptance is not user approval or operation authorization.
func WithClaimBindings(ctx context.Context, store *safeio.Store, requests []ClaimBindingRequest, callback func(ClaimBindingValidator) error) error {
	if len(requests) > 128 || callback == nil {
		return errors.New("claim authority transaction is invalid")
	}
	for _, request := range requests {
		if ValidateClaimIdentity(request.Actor) != nil || request.Expected.Validate() != nil || request.Expected.ID != request.ID || request.Expected.AttemptID != request.Attempt {
			return errors.New("claim binding transaction identity is invalid")
		}
		if request.ID != "" {
			if _, err := path(request.ID); err != nil {
				return err
			}
		}
		if request.Attempt != "" && (request.ID == "" || request.Actor.ContinuityID == "" || !safeOpaque(request.Attempt, idPattern.Compiled())) {
			return errors.New("claim binding transaction attempt is invalid")
		}
	}
	marker, err := store.ReadFile(stateformat.Path, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	if err := stateformat.Validate(marker, store); err != nil {
		return err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return err
	}
	defer release()
	return callback(func(journal history.Snapshot, now time.Time) error {
		if now.IsZero() {
			return errors.New("candidate authority clock is invalid")
		}
		for _, request := range requests {
			actual, err := bindClaimLocked(ctx, store, request.ID, request.Actor, request.Attempt, now, &journal)
			if err != nil {
				return err
			}
			if !request.Expected.SameAuthority(actual) {
				return errors.New("claim alignment authority changed at candidate time")
			}
		}
		return ctx.Err()
	})
}

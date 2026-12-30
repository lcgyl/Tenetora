//go:build windows

package safeio

import (
	"context"
	"errors"
)

// WindowsReleaseStoreController holds this home's existing, full-ID-pinned
// domain lock. Rechecking immutable versions/capacity, complete release
// publication and activation share that one exclusion. It is not a generic
// callback writer or a global lock; it grants no executable/source authority.
type WindowsReleaseStoreController struct {
	store   *Store
	session *windowsStoreSession
	release func() error
	lock    *NativeLock
	before  *WindowsReleaseStorePrevious
	facts   windowsStoreCreationFacts
	last    WindowsReleaseStoreOutcome
	closed  bool
}

func (s *Store) BeginWindowsReleaseStore(ctx context.Context, before *WindowsReleaseStorePrevious) (controller *WindowsReleaseStoreController, out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "domain-lock-prepare"
	if _, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority); ok && before == nil {
		out.RecoveryRequired = true
		out.RecoveryPath = windowsStoreTransaction
	}

	if err := s.requireNativeTransactionCreator(ctx); err != nil {
		return nil, out, err
	}
	facts := windowsStoreCreationFacts{}
	defer func() {
		out.Creation = facts
		out.TargetWrites = out.TargetWrites || facts.hasCreated()
		out.MaybeCreated = out.MaybeCreated || facts.hasUncertain()
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated
			if out.RecoveryPath == "" {
				out.RecoveryPath = facts.recoveryPath()
			}
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	var t *windowsStoreSession
	var err error
	if before != nil {
		if before.session == nil || before.session.store != s {
			return nil, out, ErrChanged
		}
		// Preserve the pre-inspection parent/lock originals. Public names are
		// selected and fully inspected again after acquisition, so a queued valid
		// writer can observe an earlier committed operation without adopting a
		// foreign or modified image.
		if err = before.checkParents(ctx, nil); err != nil {
			return nil, out, err
		}
		t, facts, err = s.prepareWindowsStoreSession(ctx, before, nil)
	} else {
		t, err = s.windowsStoreSession(ctx, false)
	}
	if err != nil {
		return nil, out, err
	}
	lock, err := s.LockExistingNative(ctx, windowsStoreLock)
	if err != nil {
		return nil, out, errors.Join(err, t.close())
	}
	controller = &WindowsReleaseStoreController{store: s, session: t, release: lock.Close, lock: lock, before: before, facts: facts}
	controller.session.creation = &controller.facts
	if err = t.check(ctx); err != nil {
		return nil, out, errors.Join(err, controller.closeWithoutOutcome())
	}
	if before != nil {
		if err = before.check(ctx, t.createdParents); err != nil {
			return nil, out, errors.Join(err, controller.closeWithoutOutcome())
		}
	}
	if before == nil {
		if _, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority); ok {
			out.RecoveryRequired = true
			out.RecoveryPath = windowsStoreTransaction
			record, journal, e := t.readRecord(ctx)
			if e == nil {
				out.Operation, out.RecordSHA = record.Operation, contentDigest(journal.raw)
				e = t.verifyTransaction(ctx, record, journal)
			}
			if e != nil {
				return nil, out, errors.Join(e, controller.closeWithoutOutcome())
			}
		}
	}
	out.Phase = "domain-locked"
	controller.last = out
	return controller, out, nil
}
func (c *WindowsReleaseStoreController) check(ctx context.Context) error {
	if c == nil || c.closed || c.store == nil || c.session == nil || c.release == nil {
		return errors.New("Windows release-store controller is absent or closed")
	}
	return errors.Join(c.session.check(ctx), c.lock.Check(ctx))
}

// BindBefore keeps the actual initial original selected before the caller's
// strict inspection. A domain-lock wait cannot authorize a replacement input;
// only ancestor IDs actually created by this Begin are added to that witness.
func (c *WindowsReleaseStoreController) BindBefore(ctx context.Context, before *WindowsReleaseStorePrevious) error {
	if err := c.check(ctx); err != nil {
		return err
	}
	if before == nil || before != c.before || before.session == nil || before.session.store != c.store {
		return ErrChanged
	}
	if err := before.check(ctx, c.session.createdParents); err != nil {
		return err
	}
	c.before = before
	return nil
}
func (c *WindowsReleaseStoreController) PublishRelease(ctx context.Context, image WindowsReleaseStoreImage) (out WindowsReleaseStoreOutcome, err error) {
	if err = c.check(ctx); err != nil {
		return out, err
	}
	if c.before == nil {
		return out, errors.New("new release publication requires a bound inspected before image")
	}
	if err = c.before.check(ctx, c.session.createdParents); err != nil {
		return out, err
	}
	out, err = c.store.publishWindowsStoreRelease(ctx, image)
	c.last = out
	return out, err
}
func (c *WindowsReleaseStoreController) Activate(ctx context.Context, image WindowsReleaseStoreImage, beforeActivate func() error) (out WindowsReleaseStoreOutcome, err error) {
	if err = c.check(ctx); err != nil {
		return out, err
	}
	image.Previous = c.before
	out, err = c.store.activateWindowsReleaseStoreControlled(ctx, image, beforeActivate, nil, c)
	c.last = out
	return out, err
}
func (c *WindowsReleaseStoreController) closeWithoutOutcome() (returned error) {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	// Release public deny-DELETE guards before the domain lock becomes available
	// to the next writer. The lock closure owns its separate original handles.
	if c.session != nil {
		returned = c.session.close()
		c.session = nil
	}
	if c.release != nil {
		returned = errors.Join(returned, c.release())
		c.release = nil
	}
	return returned
}
func (c *WindowsReleaseStoreController) Close() (out WindowsReleaseStoreOutcome, returned error) {
	if c == nil || c.closed {
		return WindowsReleaseStoreOutcome{}, nil
	}
	out = c.last
	out.Creation = c.facts
	out.TargetWrites = out.TargetWrites || c.facts.hasCreated()
	out.MaybeCreated = out.MaybeCreated || c.facts.hasUncertain()
	returned = c.closeWithoutOutcome()
	if returned != nil {
		out.Durable = false
		out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated
		returned = &WindowsReleaseStoreError{out, returned}
	}
	return out, returned
}

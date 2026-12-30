package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

var ErrWindowsOccupationWait = errors.New("temporary file occupation wait budget exhausted; original transaction preserved")

type windowsOccupationKey struct{}

// One public invocation owns one allowance. Normal work does not start a
// timer. Only a caller's already-qualified occupation wait consumes it.
type windowsOccupationBudget struct {
	mu       sync.Mutex
	id       string
	limit    time.Duration
	spent    time.Duration
	active   bool
	transfer string
}

func WithWindowsOccupationBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(windowsOccupationKey{}).(*windowsOccupationBudget); ok {
		return ctx
	}
	return context.WithValue(ctx, windowsOccupationKey{}, &windowsOccupationBudget{limit: time.Duration(windowsOccupationLimitNS)})
}

func windowsOccupationFromContext(ctx context.Context) (*windowsOccupationBudget, error) {
	budget, ok := ctx.Value(windowsOccupationKey{}).(*windowsOccupationBudget)
	if !ok || budget == nil {
		return nil, ErrChanged
	}
	return budget, nil
}

func windowsOccupationNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (b *windowsOccupationBudget) validLocked() bool {
	return b.limit > 0 && b.limit <= time.Duration(windowsOccupationLimitNS) && b.spent >= 0 && b.spent <= b.limit
}

// wait charges only the supplied native wait call, using monotonic elapsed
// time. A timeout, cancellation or native error cannot renew the allowance.
// The predicate is not a name/source validator: its domain must retain and
// authenticate the original occupied resource independently.
func (b *windowsOccupationBudget) wait(ctx context.Context, native func(time.Duration) (bool, error)) (returned error) {
	b.mu.Lock()
	if !b.validLocked() || b.active || b.transfer != "" || native == nil {
		b.mu.Unlock()
		return ErrChanged
	}
	b.active = true
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.active = false; b.mu.Unlock() }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.mu.Lock()
		remaining := b.limit - b.spent
		b.mu.Unlock()
		if remaining <= 0 {
			return ErrWindowsOccupationWait
		}
		interval := min(remaining, 100*time.Millisecond)
		started := time.Now()
		released, err := native(interval)
		elapsed := time.Since(started)
		b.mu.Lock()
		b.spent += min(elapsed, remaining)
		exhausted := elapsed > remaining || !released && b.spent == b.limit
		b.mu.Unlock()
		if err != nil {
			return err
		}
		if exhausted {
			return ErrWindowsOccupationWait
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if released {
			return nil
		}
	}
}

// reserve transfers the whole remaining allowance to one continuation. The
// parent cannot consume or export it again. Uncertain launch keeps it reserved;
// cancel is valid only before a process start was attempted.
type windowsOccupationReservation struct {
	budget    *windowsOccupationBudget
	nonce     string
	attempted bool
	cancelled bool
}

func (r *windowsOccupationReservation) startAttempted() error {
	r.budget.mu.Lock()
	defer r.budget.mu.Unlock()
	if r.cancelled || r.attempted || r.budget.transfer != r.nonce {
		return ErrChanged
	}
	r.attempted = true
	return nil
}

func (r *windowsOccupationReservation) cancel() error {
	r.budget.mu.Lock()
	defer r.budget.mu.Unlock()
	if r.attempted || r.cancelled || r.budget.transfer != r.nonce {
		return ErrChanged
	}
	r.budget.transfer = ""
	r.cancelled = true
	return nil
}

func (b *windowsOccupationBudget) reserve() (ticket windowsOccupationTransfer, reservation *windowsOccupationReservation, returned error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.validLocked() || b.active || b.transfer != "" {
		return ticket, nil, ErrChanged
	}
	if b.spent == b.limit {
		return ticket, nil, ErrWindowsOccupationWait
	}
	if b.id == "" {
		var err error
		b.id, err = windowsOccupationNonce()
		if err != nil {
			return ticket, nil, err
		}
	}
	nonce, err := windowsOccupationNonce()
	if err != nil {
		return ticket, nil, err
	}
	ticket = windowsOccupationTransfer{Invocation: b.id, Transfer: nonce, LimitNS: int64(b.limit), SpentNS: int64(b.spent)}
	b.transfer = nonce
	return ticket, &windowsOccupationReservation{budget: b, nonce: nonce}, nil
}

// Only the handoff reader may call this after authenticating the original
// inherited record, its native version, parent, worker and one-use claim.
func windowsOccupationContinuation(ctx context.Context, ticket windowsOccupationTransfer) (context.Context, *windowsOccupationBudget, error) {
	if !validWindowsOccupationTransfer(ticket) {
		return ctx, nil, ErrChanged
	}
	if previous, ok := ctx.Value(windowsOccupationKey{}).(*windowsOccupationBudget); ok {
		previous.mu.Lock()
		used := previous.id != "" || previous.spent != 0 || previous.active || previous.transfer != ""
		if used {
			previous.mu.Unlock()
			return ctx, nil, ErrChanged
		}
		previous.id = ticket.Invocation
		previous.limit = time.Duration(ticket.LimitNS)
		previous.spent = time.Duration(ticket.SpentNS)
		previous.mu.Unlock()
		return ctx, previous, nil
	}
	budget := &windowsOccupationBudget{id: ticket.Invocation, limit: time.Duration(ticket.LimitNS), spent: time.Duration(ticket.SpentNS)}
	return context.WithValue(ctx, windowsOccupationKey{}, budget), budget, nil
}

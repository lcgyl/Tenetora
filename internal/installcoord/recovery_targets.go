package installcoord

import (
	"context"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// IncludeRecoveryTargets adds already captured current producer namespaces to
// an existing recovery lease. OpenExisting has made no control namespace, and
// the caller must not publish or restore anything until this succeeds. Every
// added capture remains original across later producer waits; nothing here
// reselects a target or treats an inventory path as resource ownership.
func (l *Lease) IncludeRecoveryTargets(ctx context.Context, targets []*Target) error {
	if l == nil || l.state == nil {
		return safeio.ErrChanged
	}
	s := l.state
	if err := l.Check(ctx); err != nil {
		return err
	}
	entries := []targetEntry{}
	ranges := []controlBusinessRange{}
	added := map[*targetState]bool{}
	// No target lock is taken while the lease mutex is held: Prepare checks its
	// lease while holding the target, and that order must remain one-way.
	s.mu.Lock()
	existing := make([]*Target, 0, len(s.targets))
	for target := range s.targets {
		existing = append(existing, &Target{state: target})
	}
	s.mu.Unlock()
	for _, target := range append(existing, targets...) {
		if target == nil || target.state == nil {
			return safeio.ErrChanged
		}
		if added[target.state] {
			continue
		}
		if err := target.Check(ctx); err != nil {
			return err
		}
		facts, namespace, err := target.controlNamespaceFacts(ctx)
		if err != nil {
			return err
		}
		entries = append(entries, targetEntry{facts: facts, key: targetKey(facts.Path)})
		ranges = append(ranges, controlBusinessRange{facts: facts, namespace: namespace, original: target.state})
		added[target.state] = true
	}
	if err := checkTargetRelations(entries); err != nil {
		return err
	}
	if err := checkOriginalTargets(ctx, append(existing, targets...)); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return err
	}
	if len(s.prepared) != 0 {
		return safeio.ErrChanged
	}
	s.targets, s.businessRanges = added, ranges
	return nil
}

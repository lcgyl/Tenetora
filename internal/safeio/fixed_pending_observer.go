package safeio

import (
	"context"
	"os"
)

// PendingFixedPublication observes only whether this exact target has retained
// fixed records at a normalized relative path. It neither reads them as
// authority nor repairs unknown scenes or publications belonging to another target.
func (s *Store) PendingFixedPublication(ctx context.Context, path string) (gateReturned0 bool, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	parts, err := components(path)
	if err != nil {
		return false, err
	}
	if err := s.prepareInputRoot(); err != nil {
		return false, err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := s.checkInputRoot(); err != nil {
		return false, err
	}
	selected := selectionNamespace{store: s, path: path}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, selected.closeParents())
		if gateReturnedError != nil {
			gateReturned0 = false
		}
	}()
	parent, err := selected.openParents(parts[:len(parts)-1])
	if err != nil {
		return false, err
	}
	release, err := s.inputGateOutsideLocks(ctx, parent,
		func(p *os.Root) (func() error, error) { return fixedGate(ctx, p, false) },
		s.inputLifetime.RUnlock, s.inputLifetime.RLock)
	if err != nil {
		return false, err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	if err := selected.checkParents(); err != nil {
		return false, err
	}
	names, err := fixedRecordNames(ctx, parent, parts[len(parts)-1], 17)
	if err != nil {
		return false, err
	}
	if err := selected.checkParents(); err != nil {
		return false, err
	}
	if err := publicationReadContextError(ctx); err != nil {
		return false, err
	}
	return len(names) != 0, nil
}

package safeio

import (
	"context"
	"os"
)

// inputGateOutsideLocks is entered and returned with the caller's original
// local locks held. An independently owned parent keeps its original identity
// alive while all local locks are dropped for the native gate wait.
func (s *Store) inputGateOutsideLocks(ctx context.Context, parent *os.Root, acquire func(*os.Root) (func() error, error), unlock, relock func()) (release func() error, returned error) {
	id, err := removalDirectoryID(parent)
	if err != nil {
		return nil, err
	}
	// This is the same opened directory, not a new named child selection.
	// Root.OpenRoot owns a distinct relative handle and preserves Windows
	// sharing with DELETE creators; the ordinary input-parent policy has
	// already been established by the caller's retained parent chain.
	pinned, err := parent.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	pinnedID, err := removalDirectoryID(pinned)
	if err != nil || pinnedID != id {
		return nil, mergeCompletion(ErrChanged, err, pinned.Close())
	}
	unlock()
	defer func() {
		relock()
		if returned == nil {
			if err := s.checkInputRoot(); err != nil {
				returned = err
				if release != nil {
					returned = mergeCompletion(returned, release())
					release = nil
				}
			}
		}
	}()
	release, err = acquire(pinned)
	closeErr := pinned.Close()
	if err != nil || closeErr != nil {
		if release != nil {
			closeErr = mergeCompletion(closeErr, release())
			release = nil
		}
		return nil, mergeCompletion(err, closeErr)
	}
	return release, nil
}

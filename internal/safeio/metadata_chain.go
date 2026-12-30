package safeio

import (
	"context"
	"errors"
	"os"
)

// CheckDirectoryChain checks the selected store root and all selected child
// directories up to one leaf. Every entry retains its native identity and
// permission profile. Each must be the original parent of the next entry.
func (s *Store) CheckDirectoryChain(ctx context.Context, versions []*MetadataVersion) error {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if len(versions) == 0 {
		return publicationReadContextError(ctx)
	}
	states := make([]*metadataVersionState, 0, len(versions))
	defer func() {
		for n := len(states) - 1; n >= 0; n-- {
			states[n].mu.Unlock()
		}
	}()
	for index, version := range versions {
		if version == nil || version.state == nil || version.state.store != s {
			return ErrChanged
		}
		selected := version.state
		if index == 0 {
			if selected.path != "." {
				return ErrChanged
			}
		} else {
			parentPath, _ := splitRelative(selected.path)
			if parentPath == "" {
				parentPath = "."
			}
			if states[index-1].path != parentPath || selected.path == parentPath {
				return ErrChanged
			}
		}
		selected.mu.Lock()
		states = append(states, selected)
		if selected.closed || selected.observation.facts.Kind != "directory" || len(selected.parents) != max(0, index-1) {
			return ErrChanged
		}
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := s.checkInputRoot(); err != nil {
		return err
	}
	parentOf := func(selected *metadataVersionState) *os.Root {
		if len(selected.parents) == 0 {
			return s.root
		}
		return selected.parents[len(selected.parents)-1].root
	}
	// No observation or identity is selected again after dropping the local
	// locks. Every member may have been closed while the native gate waited.
	checkStates := func() error {
		for index, selected := range states {
			if selected.closed || selected.object == nil || selected.observation.facts.Kind != "directory" || len(selected.parents) != max(0, index-1) {
				return ErrChanged
			}
			if err := selected.checkParents(); err != nil {
				return err
			}
			if index > 0 {
				id, err := removalDirectoryID(parentOf(selected))
				if err != nil || id != states[index-1].object.id {
					return errors.Join(ErrChanged, err)
				}
			}
		}
		return nil
	}
	unlock := func() {
		s.inputLifetime.RUnlock()
		for n := len(states) - 1; n >= 0; n-- {
			states[n].mu.Unlock()
		}
	}
	relock := func() {
		for _, selected := range states {
			selected.mu.Lock()
		}
		s.inputLifetime.RLock()
	}
	for index, selected := range states {
		if err := publicationReadContextError(ctx); err != nil {
			return err
		}
		parent := parentOf(selected)
		if index == 0 {
			if err := selected.checkObjectMode(ctx, parent, ".", true); err != nil {
				return err
			}
			continue
		}
		parentID, err := removalDirectoryID(parent)
		if err != nil || parentID != states[index-1].object.id {
			return errors.Join(ErrChanged, err)
		}
		_, name := splitRelative(selected.path)
		originalID := selected.object.id
		release, err := s.inputGateOutsideLocks(ctx, parent,
			func(p *os.Root) (func() error, error) { return fixedReadGateIdentity(ctx, p, name, originalID) },
			unlock, relock)
		if err != nil {
			return err
		}
		err = checkStates()
		if err == nil {
			err = selected.checkObjectMode(ctx, parent, name, true)
		}
		err = mergeCompletion(err, release())
		if err != nil {
			return err
		}
	}
	// The pinned parents below a renamed ancestor must not be mistaken for
	// the live chain after validating a deeper object.
	for index := len(states) - 1; index > 0; index-- {
		selected := states[index]
		_, name := splitRelative(selected.path)
		if err := checkMetadataName(parentOf(selected), name, selected.object, selected.purpose); err != nil {
			return err
		}
	}
	if err := s.checkInputRoot(); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}

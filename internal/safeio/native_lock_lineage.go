package safeio

import (
	"context"
	"errors"
	"io/fs"
)

var ErrNativeLockLineage = errors.New("native machine lock lineage is missing or changed")

// BindLineage binds a stable sibling hardlink to the actual retained native
// lock object. Replacing only the named lock cannot invent a fresh recovery
// domain. The caller qualifies this control name before allowing creation.
// No failure removes or adopts a foreign anchor. Existing-only callers write
// nothing; diagnostic strings never grant lock or cleanup authority.
func (l *NativeLock) BindLineage(ctx context.Context, name string, create bool) (returned error) {
	if l == nil || l.state == nil {
		return ErrChanged
	}
	if err := ValidateComponent(name); err != nil {
		return err
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ValidateComponent(s.path); err != nil {
		return err
	}
	if err := s.checkLocked(ctx); err != nil {
		return err
	}
	if s.lineage != nil {
		if s.lineagePath != name {
			return ErrNativeLockLineage
		}
		return s.lineage.Check(ctx, s.store, name)
	}
	selected, err := s.store.SelectMetadata(ctx, name, MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) && create {
		if err := mutationContext(ctx); err != nil {
			return err
		}
		if err := s.checkLocked(ctx); err != nil {
			return err
		}
		if err := s.store.root.Link(s.path, name); err != nil {
			return errors.Join(ErrNativeLockLineage, err)
		}
		selected, err = s.store.SelectMetadata(ctx, name, MetadataPrivateOwned)
	}
	if err != nil {
		return errors.Join(ErrNativeLockLineage, err)
	}
	keep := false
	defer func() {
		if !keep {
			returned = errors.Join(returned, selected.Close())
		}
	}()
	anchor, err := selected.Facts()
	if err != nil {
		return err
	}
	original, err := s.metadata.Facts()
	if err != nil || anchor.Kind != "file" || anchor.NativeID != original.NativeID {
		return errors.Join(ErrNativeLockLineage, err)
	}
	if err := s.checkLocked(ctx); err != nil {
		return err
	}
	if err := selected.Check(ctx, s.store, name); err != nil {
		return errors.Join(ErrNativeLockLineage, err)
	}
	// The link needs a real parent barrier before a caller may rely on its
	// cross-process lineage. This is an execution step, not a readonly claim.
	if create {
		if err := syncDirectory(s.store.root); err != nil {
			return err
		}
	}
	s.lineage, s.lineagePath, keep = selected, name, true
	return s.checkLocked(ctx)
}

package safeio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// RemoveEmptyDirectory retires an already selected private empty directory
// inside a private parent. It never removes a child or adopts a replacement
// as the original selection. The caller keeps selected alive, serializes its
// private namespace and retains its durable domain recovery decision. This
// reuses the platform's held-directory protocol, not an inode-CAS primitive.
func (s *Store) RemoveEmptyDirectory(ctx context.Context, path string, selected *os.Root) error {
	return s.removeEmptyDirectory(ctx, path, selected, true)
}

// RemoveEmptyDirectoryForRemoval retires an exact selected directory as part
// of a larger authorized removal. The pre-removal fences remain strict, while
// the parent metadata is allowed to change due to this deletion.
func (s *Store) RemoveEmptyDirectoryForRemoval(ctx context.Context, path string, selected *os.Root) error {
	return s.removeEmptyDirectory(ctx, path, selected, false)
}

func (s *Store) removeEmptyDirectory(ctx context.Context, path string, selected *os.Root, checkParentAfter bool) (returned error) {
	applied := false
	defer func() {
		returned = retainNamespaceEffects(returned, applied)
		if !checkParentAfter && returned != nil {
			returned = fmt.Errorf("remove-empty-directory: %w", returned)
		}
	}()
	if selected == nil {
		return errors.New("empty-directory cleanup requires its original live selection")
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return err
	}
	parts, err := components(path)
	if err != nil {
		return err
	}
	parentPath := "."
	if len(parts) > 1 {
		parentPath, _ = splitRelative(path)
	}
	// The selected directory itself must stay private. A larger authorized
	// removal may legitimately retire it from an ordinary user parent such as
	// %LOCALAPPDATA%; that parent is bound by identity, not by private DACL.
	parentPurpose := MetadataPrivateOwned
	if !checkParentAfter {
		parentPurpose = MetadataObserve
	}
	parentMetadata, err := s.SelectMetadata(ctx, parentPath, parentPurpose)
	if err != nil {
		if !checkParentAfter {
			return fmt.Errorf("parent metadata select: %w", err)
		}
		return err
	}
	defer func() {
		if closeErr := parentMetadata.Close(); closeErr != nil {
			if !checkParentAfter {
				returned = errors.Join(returned, fmt.Errorf("parent metadata close: %w", closeErr))
			} else {
				returned = errors.Join(returned, closeErr)
			}
		}
	}()
	targetMetadata, err := s.SelectMetadata(ctx, path, MetadataPrivateOwned)
	if err != nil {
		if !checkParentAfter {
			return fmt.Errorf("target metadata select: %w", err)
		}
		return err
	}
	defer func() {
		if closeErr := targetMetadata.Close(); closeErr != nil {
			if !checkParentAfter {
				returned = errors.Join(returned, fmt.Errorf("target metadata close: %w", closeErr))
			} else {
				returned = errors.Join(returned, closeErr)
			}
		}
	}()
	facts, err := targetMetadata.Facts()
	selectedID, idErr := DirectoryIdentity(selected)
	if err != nil || idErr != nil || facts.Kind != "directory" || facts.NativeID != selectedID {
		if !checkParentAfter {
			return fmt.Errorf("target identity check: %w", errors.Join(ErrChanged, err, idErr))
		}
		return errors.Join(ErrChanged, err, idErr)
	}
	parent, name, err := s.parent(path, false)
	if err != nil {
		if !checkParentAfter {
			return fmt.Errorf("parent open: %w", err)
		}
		return err
	}
	defer func() {
		if closeErr := parent.Close(); closeErr != nil {
			if !checkParentAfter {
				returned = errors.Join(returned, fmt.Errorf("parent root close: %w", closeErr))
			} else {
				returned = errors.Join(returned, closeErr)
			}
		}
	}()
	if checkParentAfter {
		if err := privateDirectoryProfile(parent); err != nil {
			return err
		}
	}
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		if !checkParentAfter {
			return fmt.Errorf("parent gate: %w", err)
		}
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	check := func() error {
		if err := parentMetadata.CheckDirectory(ctx, s, parentPath); err != nil {
			return err
		}
		// This actual parent gate is already exclusively held. Reuse the
		// retained metadata comparison directly; reentering its public reader
		// would try to acquire the same gate and cannot validate this target.
		if err := checkHeldEmptyDirectoryMetadata(ctx, targetMetadata, parent, name); err != nil {
			return err
		}
		return checkCreatedDirectory(parent, name, selected)
	}
	if err := check(); err != nil {
		if !checkParentAfter {
			return fmt.Errorf("removal precheck: %w", err)
		}
		return err
	}
	file, err := selected.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(1)
	closeErr := file.Close()
	if len(entries) != 0 || readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil {
		return errors.Join(errors.New("selected private directory is not confirmed empty"), readErr, closeErr)
	}
	if err := check(); err != nil {
		return err
	}
	if err := removeExactHeldDirectory(ctx, parent, name, selected); err != nil {
		if !checkParentAfter {
			return fmt.Errorf("removal operation: %w", err)
		}
		return err
	}
	applied = true
	if checkParentAfter {
		if err := parentMetadata.CheckDirectory(ctx, s, parentPath); err != nil {
			return err
		}
	}
	if err := s.fixedProbe("empty-directory-before-barrier", parent, name); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		if !checkParentAfter {
			return fmt.Errorf("sync parent: %w", err)
		}
		return err
	}
	return nil
}

func checkHeldEmptyDirectoryMetadata(ctx context.Context, version *MetadataVersion, parent *os.Root, name string) error {
	s := version.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.inputLifetime.RLock()
	defer s.store.inputLifetime.RUnlock()
	if s.closed || s.store.inputClosed {
		return ErrChanged
	}
	if err := s.checkParents(); err != nil {
		return err
	}
	if err := s.checkObjectMode(ctx, parent, name, true); err != nil {
		return err
	}
	return s.checkParents()
}

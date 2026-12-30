//go:build windows

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func openStoreRoot(path string, input bool) (*os.Root, error) {
	// Preserve the ordinary Store's existing share policy. The explicit input
	// reader also prefers that policy when no creator DELETE handle conflicts.
	root, err := os.OpenRoot(path)
	if err == nil || !input || !errors.Is(err, syscall.Errno(32)) {
		return root, err
	}
	return openWindowsInputRoot(path, nil)
}

// OpenRemovalInputRoot selects an input store whose own root explicitly shares
// DELETE, so an authorized whole-home purge can retire this directory while the
// reader is still held. Ownership, identity and content fences are unchanged.
func OpenRemovalInputRoot(path string) (*Store, error) {
	root, err := openWindowsInputRoot(path, nil)
	if err != nil {
		return nil, err
	}
	return &Store{root: root, path: path, inputSharing: true}, nil
}

// The optional callback is a same-package native test seam, never an external
// flag or environment path. Production always passes nil.
func openWindowsInputRoot(path string, afterSelect func() error) (returned *os.Root, returnedErr error) {
	selected, err := openInputNamedDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		returnedErr = errors.Join(returnedErr, selected.Close())
		if returnedErr != nil && returned != nil {
			returnedErr = errors.Join(returnedErr, returned.Close())
			returned = nil
		}
	}()
	expected, err := windowsHandleIdentity(selected, true)
	if err != nil {
		return nil, err
	}
	if afterSelect != nil {
		if err := afterSelect(); err != nil {
			return nil, err
		}
	}
	for ancestor := filepath.Dir(path); ; ancestor = filepath.Dir(ancestor) {
		if ancestor == path {
			return nil, errors.New("a sharing-conflicted input volume root has no anchored parent")
		}
		parent, err := os.OpenRoot(ancestor)
		if err != nil {
			if !errors.Is(err, syscall.Errno(32)) || filepath.Dir(ancestor) == ancestor {
				return nil, err
			}
			continue
		}
		relative, relErr := filepath.Rel(ancestor, path)
		if relErr != nil || !filepath.IsLocal(relative) {
			return nil, errors.Join(relErr, parent.Close(), ErrChanged)
		}
		child, openErr := parent.OpenRoot(relative)
		if openErr != nil {
			return nil, errors.Join(openErr, parent.Close())
		}
		actual, actualID, idErr := windowsPinnedDirectory(child)
		if actual != nil {
			idErr = errors.Join(idErr, actual.Close())
		}
		// Recheck the canonical named selection, and the parent's own name/handle
		// association, while the parent and child remain open. Full native IDs,
		// not FileInfo's deferred pathname lookup, bind these observations.
		current, namedErr := openInputNamedDirectory(path)
		var currentID windowsIdentity
		if namedErr == nil {
			currentID, namedErr = windowsHandleIdentity(current, true)
			namedErr = errors.Join(namedErr, current.Close())
		}
		parentFile, parentID, parentErr := windowsPinnedDirectory(parent)
		if parentFile != nil {
			parentErr = errors.Join(parentErr, parentFile.Close())
		}
		namedParent, parentNamedErr := openInputNamedDirectory(ancestor)
		var namedParentID windowsIdentity
		if parentNamedErr == nil {
			namedParentID, parentNamedErr = windowsHandleIdentity(namedParent, true)
			parentNamedErr = errors.Join(parentNamedErr, namedParent.Close())
		}
		closeErr := parent.Close()
		if idErr != nil || namedErr != nil || parentErr != nil || parentNamedErr != nil || closeErr != nil || actualID != expected || currentID != expected || parentID != namedParentID {
			return nil, errors.Join(ErrChanged, idErr, namedErr, parentErr, parentNamedErr, closeErr, child.Close())
		}
		return child, nil
	}
}

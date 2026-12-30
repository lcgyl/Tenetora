//go:build !windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// OpenDirectory pins an ordinary directory selected through this store. The
// caller owns the handle; it must remain open while its identity is used.
func (s *Store) OpenDirectory(path string) (gateReturned0 *os.Root, gateReturnedError error) {
	parent, name, err := s.parent(path, false)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	releaseGate, gateErr := fixedReadGate(parent, name)
	if gateErr != nil {
		return nil, gateErr
	}
	defer func() {
		gateErr := releaseGate()
		gateReturnedError = mergeCompletion(gateReturnedError, gateErr)
		if gateErr != nil {
			if gateReturned0 != nil {
				gateReturnedError = mergeCompletion(gateReturnedError, gateReturned0.Close())
				gateReturned0 = nil
			}
		}
	}()

	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || redirected(before) {
		return nil, errors.New("selected directory is redirected or not a directory")
	}
	directory, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := directory.Stat(".")
	if err != nil || !os.SameFile(before, actual) {
		directory.Close()
		return nil, ErrChanged
	}
	return directory, nil
}

// MoveDirectory preserves the selected directory inode and never replaces an
// occupied destination, including an empty directory. It never recursively
// deletes either tree. A foreign source raced into the name is moved back when
// possible; otherwise its recoverable destination is retained and ErrChanged
// is returned. Content/version fences remain the domain caller's responsibility.
func (s *Store) MoveDirectory(ctx context.Context, from, to string, selected *os.Root) error {
	if selected == nil || from == to {
		return errors.New("missing selected directory or identical move paths")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := mutationSupported(ctx); err != nil {
		return err
	}
	before, err := selected.Stat(".")
	if err != nil {
		return err
	}
	origin, oldname, err := s.parent(from, false)
	if err != nil {
		return err
	}
	defer origin.Close()
	destination, newname, err := s.parent(to, true)
	if err != nil {
		return err
	}
	defer destination.Close()
	check := func() error {
		actual, err := origin.Lstat(oldname)
		if err != nil || redirected(actual) || !actual.IsDir() || !os.SameFile(before, actual) {
			return ErrChanged
		}
		if _, err := destination.Lstat(newname); !errors.Is(err, fs.ErrNotExist) {
			if err == nil {
				return fs.ErrExist
			}
			return err
		}
		for _, name := range []string{from, to} {
			live, _, err := s.parent(name, false)
			if err != nil {
				return ErrChanged
			}
			actual, actualErr := live.Stat(".")
			live.Close()
			expected := origin
			if name == to {
				expected = destination
			}
			info, infoErr := expected.Stat(".")
			if actualErr != nil || infoErr != nil || !os.SameFile(info, actual) {
				return ErrChanged
			}
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return err
	}
	if err := renamePinnedNoReplace(origin, destination, oldname, newname); err != nil {
		return err
	}
	actual, err := destination.Lstat(newname)
	if err != nil || !os.SameFile(before, actual) {
		_ = renamePinnedNoReplace(destination, origin, newname, oldname)
		return ErrChanged
	}
	for _, selection := range []struct {
		path   string
		pinned *os.Root
	}{{from, origin}, {to, destination}} {
		live, _, err := s.parent(selection.path, false)
		if err != nil {
			return ErrChanged
		}
		actual, actualErr := live.Stat(".")
		live.Close()
		expected, expectedErr := selection.pinned.Stat(".")
		if actualErr != nil || expectedErr != nil || !os.SameFile(actual, expected) {
			return ErrChanged
		}
	}
	root, rootErr := s.root.Stat(".")
	liveRoot, liveErr := os.Stat(s.path)
	if rootErr != nil || liveErr != nil || !os.SameFile(root, liveRoot) {
		return ErrChanged
	}
	return errors.Join(syncDirectory(origin), syncDirectory(destination))
}

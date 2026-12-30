package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// ConfirmDirectoryDurable flushes the caller's still-retained original private
// directory. It creates nothing and never substitutes namespace absence or a
// content hash for a real supported directory barrier. This is mutation-side
// confirmation; read-only checker contexts cannot use it.
func (s *Store) ConfirmDirectoryDurable(ctx context.Context, relative string, selected *os.Root) (returned error) {
	if selected == nil {
		return errors.New("directory durability requires its retained original")
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return err
	}
	metadata, err := s.SelectMetadata(ctx, relative, MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	if err != nil || facts.Kind != "directory" || !facts.OwnerVerified {
		return errors.Join(ErrChanged, err)
	}
	expected, err := DirectoryIdentity(selected)
	if err != nil || expected != facts.NativeID {
		return errors.Join(ErrChanged, err)
	}
	check := func() error {
		if err := metadata.CheckDirectory(ctx, s, relative); err != nil {
			return err
		}
		actual, err := DirectoryIdentity(selected)
		if err != nil || actual != expected {
			return errors.Join(ErrChanged, err)
		}
		if err := privateDirectoryProfile(selected); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return err
	}
	if err := syncDirectory(selected); err != nil {
		return err
	}
	return check()
}

// ConfirmDirectoryMoveDurable reestablishes both parent barriers for a
// journaled move whose original directory has already reached its destination.
func (s *Store) ConfirmDirectoryMoveDurable(ctx context.Context, from, to string, original *os.Root) error {
	if original == nil || from == to {
		return ErrChanged
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return err
	}
	origin, sourceName, err := s.parent(from, false)
	if err != nil {
		return err
	}
	defer origin.Close()
	destination, targetName, err := s.parent(to, false)
	if err != nil {
		return err
	}
	defer destination.Close()
	selected, err := s.SelectMetadata(ctx, to, MetadataObserve)
	if err != nil {
		return err
	}
	defer selected.Close()
	expectedID, err := DirectoryIdentity(original)
	if err != nil {
		return err
	}
	facts, err := selected.Facts()
	if err != nil || facts.Kind != "directory" || facts.NativeID != expectedID {
		return errors.Join(ErrChanged, err)
	}
	check := func() error {
		if err := selected.CheckDirectory(ctx, s, to); err != nil {
			return err
		}
		for _, side := range []struct {
			relative string
			parent   *os.Root
		}{{from, origin}, {to, destination}} {
			live, _, err := s.parent(side.relative, false)
			if err != nil {
				return err
			}
			if err := errors.Join(sameDirectoryRoots(side.parent, live), live.Close()); err != nil {
				return err
			}
		}
		if _, err := origin.Lstat(sourceName); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
		return checkCreatedDirectory(destination, targetName, original)
	}
	if err := check(); err != nil {
		return err
	}
	if err := errors.Join(syncDirectory(origin), syncDirectory(destination)); err != nil {
		return err
	}
	return check()
}

//go:build windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"runtime"
)

// OpenDirectory retains an ordinary nonreparse directory for observation.
// Metadata pins its full native identity; it grants no private ownership or
// mutation authority. MoveDirectory independently requires the private profile.
func (s *Store) OpenDirectory(relative string) (*os.Root, error) {
	ctx := context.Background()
	metadata, err := s.SelectMetadata(ctx, relative, MetadataObserve)
	if err != nil {
		return nil, err
	}
	defer metadata.Close()
	facts, err := metadata.Facts()
	if err != nil || facts.Kind != "directory" {
		return nil, errors.Join(ErrChanged, err)
	}
	parent, name, err := s.readParent(relative)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	directory, err := s.openInputDirectory(parent, name)
	if err != nil {
		return nil, err
	}
	actual, err := DirectoryIdentity(directory)
	if err != nil || actual != facts.NativeID {
		return nil, errors.Join(ErrChanged, err, directory.Close())
	}
	if err := metadata.CheckDirectory(ctx, s, relative); err != nil {
		return nil, errors.Join(err, directory.Close())
	}
	return directory, nil
}

// MoveDirectory supports the existing private lifecycle capture/restore caller.
// It preserves its original retained directory, refuses an occupied destination,
// and keeps general Windows mutation disabled. Contents remain caller-fenced.
func (s *Store) MoveDirectory(ctx context.Context, from, to string, selected *os.Root) error {
	return s.moveDirectoryWithHook(ctx, from, to, selected, nil)
}

func (s *Store) moveDirectoryWithHook(ctx context.Context, from, to string, selected *os.Root, afterNamespace func() error) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	if selected == nil || from == to {
		return errors.New("missing selected directory or identical move paths")
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, id, err := windowsPinnedDirectory(selected)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, original.Close()) }()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	if err := windowsValidatePrivate(original, user); err != nil {
		return err
	}
	metadata, err := s.SelectMetadata(ctx, from, MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	if err != nil || facts.Kind != "directory" || facts.NativeID != id.String() {
		return errors.Join(ErrChanged, err)
	}
	origin, oldname, err := s.parent(from, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, origin.Close()) }()
	destination, newname, err := s.parent(to, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, destination.Close()) }()
	// Parent metadata keeps their exact namespace/owner policy around every use.
	parentVersions := []*MetadataVersion{}
	defer func() {
		for _, v := range parentVersions {
			returned = errors.Join(returned, v.Close())
		}
	}()
	for _, name := range []string{path.Dir(from), path.Dir(to)} {
		v, e := s.SelectMetadata(ctx, name, MetadataPrivateOwned)
		if e != nil {
			return e
		}
		parentVersions = append(parentVersions, v)
	}
	checkParents := func() error {
		for n, name := range []string{path.Dir(from), path.Dir(to)} {
			if err := parentVersions[n].CheckDirectory(ctx, s, name); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	if err := checkParents(); err != nil {
		return err
	}
	if err := metadata.CheckDirectory(ctx, s, from); err != nil {
		return err
	}
	if _, err := destination.Lstat(newname); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			return fs.ErrExist
		}
		return err
	}
	// This function reopens original, denies DELETE sharing, checks its full
	// native ID against the source name, then renames handle-relatively without
	// replace. An incompatible retained handle remains a real failure.
	if err := platformNamespaceHeld(origin, destination, oldname, newname, original, id.String(), false); err != nil {
		return err
	}
	applied = true
	if afterNamespace != nil {
		if err := afterNamespace(); err != nil {
			return err
		}
	}
	if err := checkParents(); err != nil {
		return err
	}
	if err := windowsCheckNamespaceHeldName(destination, newname, original, id.String()); err != nil {
		return err
	}
	if err := windowsValidatePrivate(original, user); err != nil {
		return err
	}
	// Both original parents require actual supported NTFS namespace barriers.
	return errors.Join(syncDirectory(origin), syncDirectory(destination), checkParents())
}

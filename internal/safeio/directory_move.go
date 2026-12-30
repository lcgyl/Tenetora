package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// DirectoryIdentity describes a pinned directory for non-destructive recovery
// moves. It is not authority to recursively delete a tree or adopt its state.
func DirectoryIdentity(directory *os.Root) (string, error) { return removalDirectoryID(directory) }

// EnsureDirectory creates an ordinary private directory or verifies an existing
// one. It never changes an existing directory's permissions or removes it.
func (s *Store) EnsureDirectory(ctx context.Context, path string) error {
	_, err := s.ensureDirectoryCreation(ctx, path, true)
	return err
}

// EnsureDirectoryCreation reports whether this call's exclusive native create
// created the leaf. Its parent must already exist; no ancestors are created.
func (s *Store) EnsureDirectoryCreation(ctx context.Context, path string) (bool, error) {
	return s.ensureDirectoryCreation(ctx, path, false)
}

func (s *Store) ensureDirectoryCreation(ctx context.Context, path string, ancestors bool) (made bool, returned error) {
	defer func() {
		var applied interface{ NamespaceApplied() bool }
		made = made || errors.As(returned, &applied) && applied.NamespaceApplied()
		returned = retainNamespaceEffects(returned, made)
	}()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return false, err
	}
	parent, name, err := s.parent(path, ancestors)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	created, err := createPrivateDirectory(ctx, parent, name)
	made = created != nil || directoryRootFailed(err)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return made, err
	}
	if created != nil {
		defer func() { returned = errors.Join(returned, created.Close()) }()
		if err := s.fixedProbe("ensure-directory-created", parent, name); err != nil {
			return made, err
		}
		if err := s.recordSceneDirectory(ctx, path, created); err != nil {
			return made, err
		}
	} else {
		created, err = openInputDirectory(parent, name)
		if err != nil {
			return made, err
		}
		defer func() { returned = errors.Join(returned, created.Close()) }()
	}
	info, err := parent.Lstat(name)
	if err != nil || redirected(info) || !info.IsDir() {
		return made, errors.Join(errors.New("directory creation target is unsafe"), err)
	}
	live, _, err := s.parent(path, false)
	if err != nil {
		return made, errors.Join(ErrChanged, err)
	}
	defer func() { returned = errors.Join(returned, live.Close()) }()
	beforeErr := sameDirectoryRoots(parent, live)
	current, currentErr := live.Lstat(name)
	if beforeErr != nil || currentErr != nil {
		return made, errors.Join(ErrChanged, beforeErr, currentErr)
	}
	if created != nil {
		if err := checkCreatedDirectory(live, name, created); err != nil {
			return made, err
		}
	} else if !os.SameFile(info, current) {
		return made, ErrChanged
	}
	return made, syncDirectory(parent)
}

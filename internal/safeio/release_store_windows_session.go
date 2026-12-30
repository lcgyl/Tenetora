//go:build windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

var windowsStoreParents = []string{"state", "state/go-v1", windowsStoreDirectory}

type windowsStoreDirectoryBefore struct {
	present bool
	id      string
}

// Retain each already-existing ancestor before the ownership inspection. An
// absent ancestor cannot later be adopted from a competing creator by name.
func (p *WindowsReleaseStorePrevious) selectParents(ctx context.Context) error {
	p.directories = map[string]windowsStoreDirectoryBefore{}
	for _, name := range windowsStoreParents {
		root, err := p.session.store.OpenDirectory(name)
		if errors.Is(err, fs.ErrNotExist) {
			p.directories[name] = windowsStoreDirectoryBefore{}
			continue
		}
		if err != nil {
			return err
		}
		p.session.parents = append(p.session.parents, root)
		id, err := windowsStoreDirectoryID(ctx, root)
		if err != nil {
			return err
		}
		p.directories[name] = windowsStoreDirectoryBefore{true, id}
	}
	m, err := p.session.store.SelectMetadata(ctx, windowsStoreLock, MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	facts, err := m.Facts()
	if err != nil || facts.Kind != "file" || !facts.OwnerVerified {
		return errors.Join(ErrChanged, err, m.Close())
	}
	p.lock = m
	return nil
}
func (p *WindowsReleaseStorePrevious) checkParents(ctx context.Context, created map[string]string) error {
	for _, name := range windowsStoreParents {
		expected := p.directories[name]
		id := expected.id
		if !expected.present {
			id = created[name]
		}
		root, err := p.session.store.OpenDirectory(name)
		if id == "" {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if root != nil {
				err = errors.Join(err, root.Close())
			}
			return errors.Join(ErrChanged, err)
		}
		if err != nil {
			return err
		}
		actual, err := windowsStoreDirectoryID(ctx, root)
		err = errors.Join(err, root.Close())
		if err != nil || actual != id {
			return errors.Join(ErrChanged, err)
		}
	}
	if p.lock != nil {
		return p.lock.Check(ctx, p.session.store, windowsStoreLock)
	}
	return nil
}

// The existing creator's hooks distinguish an observed original creation from
// an error without an original handle. FILE_CREATE collisions are preserved;
// no failure path reopens a new name to manufacture creator ownership.
func windowsStoreTrackedChild(ctx context.Context, parent *os.Root, name, relative string, directory bool, facts *windowsStoreCreationFacts, hooks *windowsStoreHooks) (*os.File, windowsIdentity, error) {
	attempted, observed := false, false
	file, id, err := windowsCreatePrivateChildChecked(ctx, parent, name, directory, &windowsCreationHooks{
		afterParent: func() error {
			attempted = true
			if hooks != nil && hooks.beforeCreate != nil {
				return hooks.beforeCreate(relative, parent, name)
			}
			return nil
		},
		afterCreate: func(original *os.File) error {
			observed = true
			native, e := windowsHandleIdentity(original, directory)
			nativeID := ""
			if e == nil {
				nativeID = native.String()
			}
			facts.known(relative, nativeID)
			if e != nil {
				return e
			}
			if hooks != nil && hooks.afterCreate != nil {
				return hooks.afterCreate(relative)
			}
			return nil
		},
	})
	if err != nil {
		if attempted && !observed && !errors.Is(err, fs.ErrExist) {
			facts.unknown(relative)
		}
		return nil, windowsIdentity{}, err
	}
	facts.known(relative, id.String())
	return file, id, nil
}
func (s *Store) prepareWindowsStoreSession(ctx context.Context, previous *WindowsReleaseStorePrevious, hooks *windowsStoreHooks) (session *windowsStoreSession, facts windowsStoreCreationFacts, returned error) {
	if previous == nil || previous.session == nil {
		return nil, facts, ErrChanged
	}
	parent := s.root
	var roots []*os.Root
	defer func() {
		for n := len(roots) - 1; n >= 0; n-- {
			returned = errors.Join(returned, roots[n].Close())
		}
		if returned != nil && session != nil {
			returned = errors.Join(returned, session.close())
			session = nil
		}
	}()
	created := map[string]string{}
	for _, relative := range windowsStoreParents {
		leaf := relative[strings.LastIndex(relative, "/")+1:]
		before := previous.directories[relative]
		if before.present {
			file, id, err := windowsPrivateAtSharing(ctx, parent, leaf, true, false, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
			if err != nil {
				return nil, facts, err
			}
			if id.String() != before.id {
				return nil, facts, errors.Join(ErrChanged, file.Close())
			}
			next, err := windowsOpenCreatedRoot(ctx, parent, leaf, file, id)
			err = errors.Join(err, file.Close())
			if err != nil {
				if next != nil {
					err = errors.Join(err, next.Close())
				}
				return nil, facts, err
			}
			roots = append(roots, next)
			parent = next
			continue
		}
		file, id, err := windowsStoreTrackedChild(ctx, parent, leaf, relative, true, &facts, hooks)
		if err != nil {
			return nil, facts, err
		}
		next, err := windowsOpenCreatedRoot(ctx, parent, leaf, file, id)
		err = errors.Join(err, file.Close())
		if err != nil {
			if next != nil {
				err = errors.Join(err, next.Close())
			}
			return nil, facts, err
		}
		roots = append(roots, next)
		created[relative] = id.String()
		parent = next
		if err = windowsSyncDirectory(rootsParent(s.root, roots)); err != nil {
			return nil, facts, err
		}
	}
	// New locks are exclusive original creations; an unexpected competing name
	// is never adopted. Existing locks remain pinned by pre-inspection metadata.
	if previous.lock == nil {
		lock, err := windowsStoreCreateTracked(ctx, parent, "lock", windowsStoreLock, nil, &facts, hooks)
		if err != nil {
			return nil, facts, err
		}
		if err = windowsStoreDenyDelete(ctx, lock); err != nil {
			return nil, facts, errors.Join(err, lock.close())
		}
		session, err = s.windowsStoreSession(ctx, false)
		if err != nil {
			return nil, facts, errors.Join(err, lock.close())
		}
		lock.parent = session.state
		session.track(lock)
		if err = windowsSyncDirectory(parent); err != nil {
			return session, facts, err
		}
	} else {
		var err error
		session, err = s.windowsStoreSession(ctx, false)
		if err != nil {
			return nil, facts, err
		}
	}
	session.createdParents = created
	return session, facts, nil
}
func rootsParent(root *os.Root, roots []*os.Root) *os.Root {
	if len(roots) > 1 {
		return roots[len(roots)-2]
	}
	return root
}
func windowsStoreDenyDelete(ctx context.Context, f *windowsStoreFile) (returned error) {
	parent, _, err := windowsPinnedDirectory(f.parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	guard, err := windowsOpenLeaf(parent, f.name, 0x00120089, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	if err != nil {
		return err
	}
	id, err := windowsHandleIdentity(guard, false)
	if err != nil || id != f.id {
		return errors.Join(ErrChanged, err, guard.Close())
	}
	old := f.file
	f.file = guard
	return errors.Join(old.Close(), f.check(ctx))
}

// The fresh publisher has a genuine complete-stage observation seam. Earlier
// creator errors without that observation remain explicitly uncertain; a stage
// string alone never manufactures a known target write.
func (s *Store) PublishWindowsReleaseStoreFresh(ctx context.Context, name string, image PrivateRuntimeImage, beforeActivate func() error, authorize func(WindowsRuntimePublication) error) (initial PrivateRuntimeOutcome, out WindowsReleaseStoreOutcome, returned error) {
	observed := false
	initial, returned = s.publishPrivateRuntimeAuthorized(ctx, name, image, beforeActivate, &windowsRuntimeHooks{afterStage: func(string) error { observed = true; return nil }}, authorize)
	out = WindowsReleaseStoreOutcome{TargetWrites: observed || initial.Published, ReleasePublished: initial.Published, Published: initial.Published, RecoveryRequired: initial.RecoveryRequired, Phase: "fresh-runtime-publish", RecoveryPath: initial.Stage}
	if returned != nil && !out.TargetWrites && (initial.Stage != "" || initial.RecoveryRequired) {
		out.MaybeCreated = true
		out.RecoveryRequired = true
	}
	if returned != nil {
		returned = &WindowsReleaseStoreError{out, returned}
	}
	return initial, out, returned
}

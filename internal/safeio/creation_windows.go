//go:build windows

package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
)

// A creation parent is an ordinary, already selected directory. It need not
// have the private-child DACL: a user's ordinary profile can contain the first
// private governance directory. Named opens below only check the retained
// parent's identity; all creation remains relative to its original handle.
type windowsCreationParent struct {
	closeHooks *windowsCreationHooks // Bounded same-package release seam; nil in production.
	root       *os.Root
	file       *os.File
	id         windowsIdentity
	name       string
	security   string
}

func selectWindowsCreationParent(ctx context.Context, root *os.Root) (*windowsCreationParent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, id, err := windowsPinnedDirectory(root)
	if err != nil {
		return nil, err
	}
	selected := &windowsCreationParent{root: root, file: file, id: id, name: root.Name()}
	selected.security, err = windowsSecuritySnapshot(file)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if err := selected.check(ctx); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return selected, nil
}

func (p *windowsCreationParent) check(ctx context.Context) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	id, err := windowsHandleIdentity(p.file, true)
	if err != nil || id != p.id {
		return errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(p.file)
	if err != nil || security != p.security {
		return errors.Join(ErrChanged, err)
	}
	current, actual, err := windowsPinnedDirectory(p.root)
	if current != nil {
		err = errors.Join(err, windowsCloseOwnedParent(current, "parent-current", p.closeHooks))
	}
	if err != nil || actual != p.id || p.root.Name() != p.name {
		return errors.Join(ErrChanged, err)
	}
	named, err := openInputNamedDirectory(p.name)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer func() { returned = errors.Join(returned, windowsCloseOwnedParent(named, "parent-name", p.closeHooks)) }()
	actual, err = windowsHandleIdentity(named, true)
	if err != nil || actual != p.id {
		return errors.Join(ErrChanged, err)
	}
	return ctx.Err()
}

// windowsCreationHooks are bounded same-package fault seams. Production has no
// environment/CLI trigger and always supplies nil hooks.
type windowsCreationHooks struct {
	beforeOwnedClose func(string, *os.File)
	afterParent      func() error
	afterCreate      func(*os.File) error
	beforeRootOpen   func() error
}

// Observe only the owned release boundary. The callback never supplies an
// error or an alternative handle; the actual Close result remains authoritative.
func windowsCloseOwnedParent(file *os.File, kind string, hooks *windowsCreationHooks) error {
	if hooks != nil && hooks.beforeOwnedClose != nil {
		hooks.beforeOwnedClose(kind, file)
	}
	return file.Close()
}

// windowsCreatePrivateChild creates exactly one new private leaf under the
// retained ordinary parent. File0600/directory0700 mean the native protected
// current-user-only descriptor, not synthetic Windows mode bits. FILE_CREATE
// is exclusive; existing objects are never opened, adopted or ACL-repaired.
// The caller owns the returned handle. This primitive makes no publication,
// namespace-durability, transaction or execution-authority claim.
func windowsCreatePrivateChild(ctx context.Context, parent *os.Root, name string, directory bool) (*os.File, windowsIdentity, error) {
	return windowsCreatePrivateChildChecked(ctx, parent, name, directory, nil)
}

func windowsCreatePrivateChildChecked(ctx context.Context, parent *os.Root, name string, directory bool, hooks *windowsCreationHooks) (*os.File, windowsIdentity, error) {
	access := uint32(0x00120089) // FILE_GENERIC_READ, including READ_CONTROL.
	if !directory {
		access |= 0x00120116 // FILE_GENERIC_WRITE.
	}
	return windowsCreatePrivateChildAccessChecked(ctx, parent, name, directory, access, hooks)
}

func windowsCreatePrivateChildAccessChecked(ctx context.Context, parent *os.Root, name string, directory bool, access uint32, hooks *windowsCreationHooks) (created *os.File, identity windowsIdentity, returned error) {
	applied := false
	defer func() { returned = retainNamespaceEffects(returned, applied) }()
	var zero windowsIdentity
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	if _, err := windowsLeaf(name); err != nil {
		return nil, zero, err
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, zero, err
	}
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, zero, err
	}
	// A failed parent release must not deliver a new owned handle. Closing that
	// handle preserves the created object and lets the caller report uncertainty.
	defer func() {
		if closeErr := windowsCloseOwnedParent(selected.file, "creation-parent", hooks); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if created != nil {
				returned = errors.Join(returned, created.Close())
				created = nil
				identity = windowsIdentity{}
			}
		}
	}()
	descriptor, err := windowsPrivateDescriptor(user)
	if err != nil {
		return nil, zero, err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	if hooks != nil && hooks.afterParent != nil {
		if err := hooks.afterParent(); err != nil {
			return nil, zero, err
		}
	}
	if err := selected.check(ctx); err != nil {
		return nil, zero, err
	}
	options := uint32(windowsDirectoryFile)
	if !directory {
		options = windowsNonDirectory
	}
	file, err := windowsOpenLeaf(selected.file, name, access, windowsFileCreate, options, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, descriptor)
	runtime.KeepAlive(user)
	if err != nil {
		return nil, zero, err
	}
	applied = true
	fail := func(cause error) (*os.File, windowsIdentity, error) {
		// A name can now contain a different object. Even an original created
		// object requires a separately authorized recovery decision before removal.
		return nil, zero, errors.Join(cause, file.Close())
	}
	id, err := windowsHandleIdentity(file, directory)
	if err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	if hooks != nil && hooks.afterCreate != nil {
		if err := hooks.afterCreate(file); err != nil {
			return fail(err)
		}
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	if _, err := publicationFileIDAt(parent, name, file); err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	currentUser, err := windowsCurrentUserSID()
	if err != nil {
		return fail(err)
	}
	equal, err := windowsEqualSID(user, currentUser)
	if err != nil || !equal {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	return file, id, nil
}

// windowsOpenCreatedRoot never replaces the still-open original directory with
// a later selected name. It neither takes ownership of created nor claims that
// a caller-supplied handle is an installation/publication receipt.
func windowsOpenCreatedRoot(ctx context.Context, parent *os.Root, name string, created *os.File, expected windowsIdentity) (*os.Root, error) {
	return windowsOpenCreatedRootChecked(ctx, parent, name, created, expected, nil)
}

func windowsOpenCreatedRootChecked(ctx context.Context, parent *os.Root, name string, created *os.File, expected windowsIdentity, hooks *windowsCreationHooks) (opened *os.Root, returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := windowsLeaf(name); err != nil {
		return nil, err
	}
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := windowsCloseOwnedParent(selected.file, "root-parent", hooks); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if opened != nil {
				returned = errors.Join(returned, opened.Close())
				opened = nil
			}
		}
	}()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	checkOriginal := func() error {
		if err := selected.check(ctx); err != nil {
			return err
		}
		currentUser, err := windowsCurrentUserSID()
		if err != nil {
			return err
		}
		equal, err := windowsEqualSID(user, currentUser)
		if err != nil || !equal {
			return errors.Join(ErrChanged, err)
		}
		actual, err := windowsHandleIdentity(created, true)
		if err != nil || actual != expected {
			return errors.Join(ErrChanged, err)
		}
		if err := windowsValidatePrivate(created, user); err != nil {
			return err
		}
		_, err = publicationFileIDAt(parent, name, created)
		return err
	}
	if err := checkOriginal(); err != nil {
		return nil, err
	}
	if hooks != nil && hooks.beforeRootOpen != nil {
		if err := hooks.beforeRootOpen(); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	fail := func(cause error) (*os.Root, error) { return nil, errors.Join(cause, root.Close()) }
	file, actual, err := windowsPinnedDirectory(root)
	if err != nil {
		return fail(err)
	}
	privateErr := windowsValidatePrivate(file, user)
	closeErr := file.Close()
	if actual != expected || privateErr != nil || closeErr != nil {
		return fail(errors.Join(ErrChanged, privateErr, closeErr))
	}
	if err := checkOriginal(); err != nil {
		return fail(err)
	}
	return root, nil
}

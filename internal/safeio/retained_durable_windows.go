package safeio

import (
	"context"
	"errors"
	"os"
	"strings"
)

// This mutation-side entry confirms an explicitly private file; it does not
// turn a general readable path or a Go display mode into write authority.
func platformConfirmFileDurable(ctx context.Context, store *Store, path, sha string, limit int64) (returned error) {
	if !removalDigest.MatchString(sha) || limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid durability confirmation input")
	}
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return err
	}
	parent, name, err := store.parent(path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	if err := fixedGuard(parent, name); err != nil {
		return &FixedError{FixedOutcome{Status: "pending", Target: path, RecoveryRequired: true, RecoveryPath: fixedMarker(name)}, err}
	}
	raw, held, err := selectFileVersionAt(ctx, parent, name, limit)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, held.Close()) }()
	if held.version.Mode != 0600 || held.version.NativeProfile != "" || contentDigest(raw) != sha {
		return ErrChanged
	}
	type directory struct {
		relative string
		handle   *os.Root
		version  directoryVersion
	}
	parts, err := components(path)
	if err != nil {
		return err
	}
	var dirs []directory
	defer func() {
		for _, d := range dirs {
			returned = errors.Join(returned, d.handle.Close())
		}
	}()
	open := func(relative string) (*os.Root, error) {
		if relative == "" {
			return store.root.OpenRoot(".")
		}
		selected, _, err := store.parent(relative+"/durability-placeholder", false)
		return selected, err
	}
	for i := range parts {
		relative := strings.Join(parts[:i], "/")
		handle, e := open(relative)
		if e != nil {
			return e
		}
		version, e := selectDirectoryVersion(handle)
		if e != nil {
			handle.Close()
			return e
		}
		dirs = append(dirs, directory{relative, handle, version})
	}
	if err := store.fixedProbe("confirm-private-selected", parent, name); err != nil {
		return err
	}
	fence := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fixedGuard(parent, name); err != nil {
			return err
		}
		if err := store.fixedLiveParentVersion(path, parent, dirs[len(dirs)-1].version); err != nil {
			return err
		}
		if err := held.check(ctx, parent, name, limit); err != nil {
			return err
		}
		if err := sameDirectoryRoots(parent, dirs[len(dirs)-1].handle); err != nil {
			return err
		}
		for _, d := range dirs {
			if err := d.version.check(d.handle); err != nil {
				return err
			}
			live, err := open(d.relative)
			if err != nil {
				return err
			}
			checkErr := d.version.check(live)
			if err := errors.Join(checkErr, live.Close()); err != nil {
				return err
			}
		}
		return nil
	}
	if err := fence(); err != nil {
		return err
	}
	if err := syncHeldPublication(held.file); err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := fence(); err != nil {
			return err
		}
		if err := syncDirectory(dirs[i].handle); err != nil {
			return err
		}
	}
	return fence()
}

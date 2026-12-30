package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// ConfirmFileDurable is an explicit mutation-side durability confirmation. It
// changes no bytes/modes and creates no file, directory or lock. It must not be
// called by ordinary queries merely because they can read the selected bytes.
func (s *Store) ConfirmFileDurable(ctx context.Context, path, expectedSHA string, limit int64) error {
	return platformConfirmFileDurable(ctx, s, path, expectedSHA, limit)
}

func (s *Store) confirmFileDurableLegacy(ctx context.Context, path, expectedSHA string, limit int64) (gateReturnedError error) {
	if !removalDigest.MatchString(expectedSHA) || limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid durability confirmation input")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := mutationSupported(ctx); err != nil {
		return err
	}
	parent, name, err := s.parent(path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	if err = fixedGuard(parent, name); err != nil {
		return &FixedError{FixedOutcome{Status: "pending", Target: path, RecoveryRequired: true, RecoveryPath: fixedMarker(name)}, err}
	}
	file, err := parent.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	selected, err := file.Stat()
	if err != nil || !selected.Mode().IsRegular() {
		return ErrChanged
	}
	type directoryVersion struct {
		relative string
		handle   *os.Root
		info     fs.FileInfo
	}
	dirs := []directoryVersion{}
	defer func() {
		for _, d := range dirs {
			d.handle.Close()
		}
	}()
	parts, err := components(path)
	if err != nil {
		return err
	}
	for i := 0; i < len(parts); i++ {
		relative := strings.Join(parts[:i], "/")
		var handle *os.Root
		if relative == "" {
			handle, err = s.root.OpenRoot(".")
		} else {
			handle, _, err = s.parent(relative+"/durability-placeholder", false)
		}
		if err != nil {
			return err
		}
		info, e := handle.Stat(".")
		if e != nil {
			handle.Close()
			return e
		}
		dirs = append(dirs, directoryVersion{relative, handle, info})
	}
	fence := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.fixedLiveParent(path, dirs[len(dirs)-1].info); err != nil {
			return err
		}
		if err := fixedGuard(parent, name); err != nil {
			return err
		}
		raw, info, e := readRegularAt(parent, name, limit)
		if e != nil || !os.SameFile(selected, info) || info.Mode() != selected.Mode() || contentDigest(raw) != expectedSHA {
			return ErrChanged
		}
		held, e := file.Stat()
		if e != nil || !os.SameFile(selected, held) || held.Mode() != selected.Mode() {
			return ErrChanged
		}
		for _, d := range dirs {
			held, e := d.handle.Stat(".")
			if e != nil || !os.SameFile(d.info, held) || d.info.Mode() != held.Mode() {
				return ErrChanged
			}
			var live *os.Root
			if d.relative == "" {
				live, e = s.root.OpenRoot(".")
			} else {
				live, _, e = s.parent(d.relative+"/durability-placeholder", false)
			}
			if e != nil {
				return ErrChanged
			}
			actual, e := live.Stat(".")
			live.Close()
			if e != nil || !os.SameFile(d.info, actual) || d.info.Mode() != actual.Mode() {
				return ErrChanged
			}
		}
		return nil
	}
	if err = fence(); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	// Flush from the leaf parent through the explicit selected Store root. No
	// guessed external account path or unrelated filesystem namespace is opened.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err = syncDirectory(dirs[i].handle); err != nil {
			return err
		}
	}
	return fence()
}

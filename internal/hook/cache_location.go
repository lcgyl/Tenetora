package hook

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// cacheLocation retains directory handles for the explicitly selected ordinary
// cache override. Its creation never traverses an uninspected symbolic link or
// interprets native POSIX basenames as fixed governance component names.
type cacheLocation struct {
	store    *safeio.Store
	dirs     []cacheDirectory
	override string
}
type cacheDirectory struct {
	path    string
	handle  *os.Root
	info    fs.FileInfo
	managed bool
}

func (l *cacheLocation) close() {
	if l.store != nil {
		l.store.Close()
	}
	for _, d := range l.dirs {
		d.handle.Close()
	}
}
func (l *cacheLocation) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, d := range l.dirs {
		path, err := installregistry.NormalizePath(d.path, "")
		if err != nil || path != d.path {
			return safeio.ErrChanged
		}
		named, err := os.Lstat(path)
		held, e := d.handle.Stat(".")
		if err != nil || e != nil || !named.IsDir() || !os.SameFile(d.info, named) || !os.SameFile(d.info, held) || named.Mode() != d.info.Mode() {
			return safeio.ErrChanged
		}
		if d.managed || d.path == l.override || strings.HasPrefix(d.path, l.override+string(filepath.Separator)) {
			if err := checkPrivateCacheDirectory(ctx, path, d.handle); err != nil {
				return errors.New("Hook cache override is not private")
			}
		}
	}
	return nil
}

func checkPrivateCacheDirectory(ctx context.Context, path string, root *os.Root) (returned error) {
	store, err := safeio.Open(path)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	selected, err := store.SelectMetadata(ctx, ".", safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	facts, err := selected.Facts()
	id, identityErr := safeio.DirectoryIdentity(root)
	if err != nil || identityErr != nil || facts.NativeID != id || facts.Kind != "directory" ||
		runtime.GOOS != "windows" && facts.Mode.Perm() != 0700 {
		return errors.Join(safeio.ErrChanged, err, identityErr)
	}
	return selected.CheckDirectory(ctx, store, ".")
}

func openCache(ctx context.Context, p Prepared, create bool) (*cacheLocation, error) {
	if p.cacheOverride == "" {
		store, err := safeio.Open(p.Root)
		if err != nil {
			return nil, err
		}
		return &cacheLocation{store: store}, nil
	}
	base, err := installregistry.NormalizePath(p.cacheOverride, "")
	if err != nil {
		return nil, err
	}
	if base == filepath.Dir(base) {
		return nil, errors.New("Hook cache override cannot be a filesystem root")
	}
	anchor := base
	var anchorInfo fs.FileInfo
	for {
		info, e := os.Lstat(anchor)
		if e == nil {
			if !info.IsDir() {
				return nil, errors.New("Hook cache ancestor is not a directory")
			}
			anchorInfo = info
			break
		}
		if !errors.Is(e, fs.ErrNotExist) {
			return nil, e
		}
		if !create {
			return nil, fs.ErrNotExist
		}
		anchor = filepath.Dir(anchor)
	}
	handle, err := os.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	info, err := handle.Stat(".")
	if err != nil || !os.SameFile(anchorInfo, info) || anchorInfo.Mode() != info.Mode() {
		handle.Close()
		if err == nil {
			err = safeio.ErrChanged
		}
		return nil, err
	}
	l := &cacheLocation{override: base, dirs: []cacheDirectory{{anchor, handle, info, anchor == base}}}
	fail := func(err error) (*cacheLocation, error) { l.close(); return nil, err }
	relative, _ := filepath.Rel(anchor, base)
	current := anchor
	if relative != "." {
		for _, part := range strings.Split(relative, string(filepath.Separator)) {
			if err = l.check(ctx); err != nil {
				return fail(err)
			}
			parent := l.dirs[len(l.dirs)-1].handle
			current = filepath.Join(current, part)
			named, e := parent.Lstat(part)
			if errors.Is(e, fs.ErrNotExist) && create {
				if e = createCacheDirectory(ctx, parent, filepath.Dir(current), part); e != nil {
					return fail(e)
				}
				named, e = parent.Lstat(part)
			}
			if e != nil || !named.IsDir() || named.Mode()&os.ModeSymlink != 0 {
				if e == nil {
					e = errors.New("Hook cache directory is redirected or not ordinary")
				}
				return fail(e)
			}
			child, e := parent.OpenRoot(part)
			if e != nil {
				return fail(e)
			}
			opened, e := child.Stat(".")
			if e != nil || !os.SameFile(named, opened) {
				child.Close()
				return fail(safeio.ErrChanged)
			}
			l.dirs = append(l.dirs, cacheDirectory{current, child, opened, true})
		}
	}
	if err = l.check(ctx); err != nil {
		return fail(err)
	}
	l.store, err = safeio.Open(base)
	if err != nil {
		return fail(err)
	}
	return l, l.check(ctx)
}

func createCacheDirectory(ctx context.Context, parent *os.Root, parentPath, name string) (returned error) {
	if runtime.GOOS == "windows" {
		store, err := safeio.Open(parentPath)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, store.Close()) }()
		original, err := parent.Stat(".")
		current, currentErr := store.RootInfo()
		if err != nil || currentErr != nil || !os.SameFile(original, current) {
			return errors.Join(safeio.ErrChanged, err, currentErr)
		}
		return store.EnsureDirectory(ctx, name)
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return errors.New("native Hook cache directory writer is not implemented on this platform")
	}
	if err := parent.Mkdir(name, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
func (p Prepared) CachePath() string {
	path, _ := cachePaths(p)
	base := p.Root
	if p.cacheOverride != "" {
		base = p.cacheOverride
	}
	return filepath.Join(base, filepath.FromSlash(path))
}

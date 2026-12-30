package runtimeobservation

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

type directory struct {
	path    string
	version *safeio.MetadataVersion
	managed bool
}
type selection struct {
	nativeLock                                        *safeio.NativeLock
	home, anchor                                      string
	suffix, platform, projectHash, dataPath, lockPath string
	store                                             *safeio.Store
	dirs                                              []directory
	lockVersion                                       *safeio.InputVersion
}

func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func selectHome(ctx context.Context, raw, suffix, platform, projectHash string) (*selection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	home, err := installregistry.NormalizePath(raw, "")
	if err != nil {
		return nil, err
	}
	if home == filepath.Dir(home) {
		return nil, errors.New("observation home cannot be a filesystem root")
	}
	anchor := home
	for {
		info, e := os.Lstat(anchor)
		if e == nil {
			if !info.IsDir() {
				return nil, errors.New("observation home ancestor is not a directory")
			}
			break
		}
		if !errors.Is(e, fs.ErrNotExist) {
			return nil, e
		}
		anchor = filepath.Dir(anchor)
	}
	store, err := safeio.Open(anchor)
	if err != nil {
		return nil, err
	}
	s := &selection{home: home, anchor: anchor, store: store, suffix: suffix, platform: platform, projectHash: projectHash, dataPath: filepath.ToSlash(filepath.Join(suffix, platform, projectHash+".json")), lockPath: filepath.ToSlash(filepath.Join(suffix, platform, "."+projectHash+".lock"))}
	paths := []string{anchor}
	rel, _ := filepath.Rel(anchor, home)
	current := anchor
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			current = filepath.Join(current, part)
			paths = append(paths, current)
		}
	}
	current = home
	for _, part := range strings.Split(filepath.ToSlash(filepath.Join(suffix, platform)), "/") {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		paths = append(paths, current)
	}
	for _, path := range paths {
		d := directory{path: path, managed: path == home || strings.HasPrefix(path, home+string(filepath.Separator))}
		d.version, err = s.selectDirectory(ctx, d)
		if absent(err) {
			err = nil
		} // No version exists until explicit preparation succeeds.
		if err != nil {
			s.close()
			return nil, err
		}
		s.dirs = append(s.dirs, d)
	}
	if err = s.check(ctx); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
func (s *selection) relative(path string) string {
	rel, _ := filepath.Rel(s.anchor, path)
	return filepath.ToSlash(rel)
}
func (s *selection) target(path string) string {
	return s.relative(filepath.Join(s.home, filepath.FromSlash(path)))
}
func (s *selection) selectDirectory(ctx context.Context, d directory) (*safeio.MetadataVersion, error) {
	purpose := safeio.MetadataObserve
	if d.managed {
		purpose = safeio.MetadataPrivateOwned
	}
	version, err := s.store.SelectMetadata(ctx, s.relative(d.path), purpose)
	if err != nil {
		return nil, err
	}
	facts, err := version.Facts()
	if err != nil || facts.Kind != "directory" || d.managed && !facts.OwnerVerified || d.managed && d.path != s.home && runtime.GOOS != "windows" && facts.Mode.Perm() != 0700 {
		version.Close()
		return nil, errors.Join(err, errors.New("observation storage directory is not private or changed kind"))
	}
	return version, nil
}
func (s *selection) close() {
	if s.nativeLock != nil {
		s.nativeLock.Close()
	}
	if s.lockVersion != nil {
		s.lockVersion.Close()
	}
	for _, d := range s.dirs {
		if d.version != nil {
			d.version.Close()
		}
	}
	if s.store != nil {
		s.store.Close()
	}
}
func (s *selection) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		chain := make([]*safeio.MetadataVersion, 0, len(s.dirs))
		missing := false
		for _, directory := range s.dirs {
			if directory.version == nil {
				missing = true
				continue
			}
			if missing {
				return safeio.ErrChanged
			}
			chain = append(chain, directory.version)
		}
		if err := s.store.CheckDirectoryChain(ctx, chain); err != nil {
			return err
		}
	} else {
		for _, d := range s.dirs {
			if d.version == nil {
				continue
			}
			// The retained version validates absolute ancestors, then walks the
			// selected relative namespace without following redirections.
			if err := d.version.CheckDirectory(ctx, s.store, s.relative(d.path)); err != nil {
				return err
			}
		}
	}
	return s.checkLock(ctx)
}
func (s *selection) prepare(ctx context.Context) error {
	for i := range s.dirs {
		d := &s.dirs[i]
		if d.version == nil {
			if err := s.check(ctx); err != nil {
				return err
			}
			if err := s.store.EnsureDirectory(ctx, s.relative(d.path)); err != nil {
				return err
			}
			var err error
			d.version, err = s.selectDirectory(ctx, *d)
			if err != nil {
				return err
			}
		}
	}
	return s.check(ctx)
}
func (s *selection) lock(ctx context.Context) (func() error, error) {
	path := s.target(s.lockPath)
	if _, err := s.store.EntryKind(path); absent(err) {
		if err = s.store.PublishNewContext(ctx, path, nil); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return s.lockSelected(ctx, path)
}
func (s *selection) storageFingerprint() string {
	return fingerprint(filepath.Join(s.home, filepath.FromSlash(s.suffix)))
}

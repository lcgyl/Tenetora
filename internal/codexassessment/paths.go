package codexassessment

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func absolutePath(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 || !filepath.IsAbs(raw) {
		return "", errors.New("assessment requires explicit bounded absolute paths")
	}
	for _, component := range strings.Split(filepath.ToSlash(raw), "/") {
		if component == ".." {
			return "", errors.New("assessment path contains parent traversal")
		}
	}
	return filepath.Clean(raw), nil
}

// Existing components must be unredirected. Only the platform's standard
// /var and /tmp aliases are normalized; no user symlink becomes an implicit root.
func safePath(raw string) (string, error) {
	absolute, err := absolutePath(raw)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(absolute)
	current := volume + string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(absolute, current), string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", errors.New("assessment path is unavailable")
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
			continue
		}
		expected := map[string]string{"/var": "/private/var", "/tmp": "/private/tmp"}[current]
		target, readErr := os.Readlink(current)
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(current), target)
		}
		if expected == "" || readErr != nil || target != expected {
			return "", errors.New("assessment path is redirected")
		}
	}
	// Normalize only already-checked system aliases without following a new link.
	for _, prefix := range []string{"/var", "/tmp"} {
		if absolute == prefix || strings.HasPrefix(absolute, prefix+"/") {
			target, err := os.Readlink(prefix)
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(prefix), target)
			}
			if err == nil && target == "/private"+prefix {
				absolute = "/private" + absolute
			}
		}
	}
	return absolute, nil
}

func readFile(raw string, limit int64) ([]byte, error) {
	path, err := safePath(raw)
	if err != nil {
		return nil, err
	}
	store, err := openSafeRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer store.Close()
	value, err := store.ReadFile(filepath.Base(path), limit)
	if err == nil {
		err = stableRoot(store)
	}
	return value, err
}

func stableRoot(store *safeio.Store) error {
	path, err := safePath(store.Path())
	if err != nil || path != store.Path() {
		return errors.New("assessment observation root changed")
	}
	pinned, err := store.RootInfo()
	if err != nil {
		return err
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(pinned, current) {
		return errors.New("assessment observation root identity changed")
	}
	return nil
}

func openSafeRoot(raw string) (*safeio.Store, error) {
	path, err := safePath(raw)
	if err != nil {
		return nil, err
	}
	store, err := safeio.Open(path)
	if err != nil {
		return nil, err
	}
	if err := stableRoot(store); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}

package governance

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func allowedSystemAlias(name string) bool {
	expected := map[string]string{"/var": "/private/var", "/tmp": "/private/tmp"}[name]
	if expected == "" {
		return false
	}
	target, err := os.Readlink(name)
	if err != nil {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(name), target)
	}
	info, err := os.Stat(expected)
	return err == nil && info.IsDir() && filepath.Clean(target) == expected
}
func lexicalProjectRoot(raw string) (string, error) {
	if !utf8.ValidString(raw) || len(raw) > 4096 || strings.ContainsRune(raw, 0) {
		return "", errors.New("invalid governance project path")
	}
	for _, part := range strings.Split(filepath.ToSlash(raw), "/") {
		if part == ".." {
			return "", errors.New("governance project path contains parent traversal")
		}
	}
	absolute, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	if absolute == filepath.Dir(absolute) {
		return "", errors.New("governance project cannot be filesystem root")
	}
	leaf, err := os.Lstat(absolute)
	if err != nil {
		return "", err
	}
	if leaf.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return "", errors.New("selected project root is redirected")
	}
	volume := filepath.VolumeName(absolute)
	current := volume + string(filepath.Separator)
	remainder := strings.TrimPrefix(filepath.ToSlash(absolute), filepath.ToSlash(current))
	for _, part := range strings.Split(remainder, "/") {
		if part == "" {
			continue
		}
		current = filepath.Join(current, filepath.FromSlash(part))
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		redirected := info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
		if redirected && !allowedSystemAlias(current) {
			return "", errors.New("governance project has redirected ancestor")
		}
		if !redirected && !info.IsDir() {
			return "", errors.New("governance project ancestor is not a directory")
		}
	}
	return absolute, nil
}
func openClassificationRoot(raw string) (*safeio.Store, error) {
	absolute, err := lexicalProjectRoot(raw)
	if err != nil {
		return nil, err
	}
	store, err := safeio.Open(absolute)
	if err != nil {
		return nil, err
	}
	// Canonical root selection must still agree after the descriptor opens. A
	// root alias introduced during selection cannot become implicit authority.
	if _, err := lexicalProjectRoot(absolute); err != nil {
		store.Close()
		return nil, err
	}
	current, err := filepath.EvalSymlinks(absolute)
	if err != nil || store.Fingerprint() != digest([]byte(current)) {
		store.Close()
		return nil, errors.New("selected governance root changed while opening")
	}
	return store, nil
}

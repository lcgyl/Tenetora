package installregistry

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DisplayPath keeps macOS system aliases in the spelling supplied by users.
// Internal ownership and safety checks continue to use NormalizePath's
// canonical path.
func DisplayPath(value string) string {
	if runtime.GOOS != "darwin" {
		return value
	}
	for _, alias := range []struct{ canonical, display string }{
		{"/private/var", "/var"},
		{"/private/tmp", "/tmp"},
	} {
		if value == alias.canonical {
			return alias.display
		}
		if strings.HasPrefix(value, alias.canonical+string(filepath.Separator)) {
			return alias.display + strings.TrimPrefix(value, alias.canonical)
		}
	}
	return value
}

// NormalizePath is environment-free. Missing suffixes remain valid inventory
// locators; every existing component is inspected before canonicalization.
func NormalizePath(raw, userHome string) (string, error) {
	if raw == "~" {
		raw = userHome
	} else if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, "~\\") {
		raw = filepath.Join(userHome, raw[2:])
	}
	if raw == "" || !utf8.ValidString(raw) || len(raw) > 4096 {
		return "", errors.New("invalid registry path")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", errors.New("registry path contains control characters")
		}
	}
	for _, part := range strings.Split(filepath.ToSlash(raw), "/") {
		if part == ".." {
			return "", errors.New("registry path contains parent traversal")
		}
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(abs)
	current := volume + string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, current), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			expected := map[string]string{"/tmp": "/private/tmp", "/var": "/private/var"}[current]
			target, e := os.Readlink(current)
			if e != nil || expected == "" {
				return "", errors.New("registry path has a redirected component")
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(current), target)
			}
			if filepath.Clean(target) != expected {
				return "", errors.New("registry path has an unexpected system alias")
			}
		} else if !info.IsDir() && current != abs {
			return "", errors.New("registry path ancestor is not a directory")
		}
	}
	// Eval only the existing prefix, preserving missing project suffixes for
	// stale pruning without following a previously uninspected alias.
	existing := abs
	tail := []string{}
	for {
		_, err := os.Lstat(existing)
		if !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return "", err
			}
			break
		}
		tail = append(tail, filepath.Base(existing))
		existing = filepath.Dir(existing)
	}
	canonical, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return "", err
	}
	for i := len(tail) - 1; i >= 0; i-- {
		canonical = filepath.Join(canonical, tail[i])
	}
	return canonical, nil
}

func ResolveHomes(config Config) (Homes, error) {
	var h Homes
	var err error
	if config.UserHome == "" {
		return h, errors.New("explicit user home is required")
	}
	if h.UserHome, err = NormalizePath(config.UserHome, config.UserHome); err != nil {
		return h, err
	}
	if config.OSUserHome == "" {
		config.OSUserHome = h.UserHome
	}
	if h.OSUserHome, err = NormalizePath(config.OSUserHome, h.UserHome); err != nil {
		return h, err
	}
	if config.RuntimeHome == "" {
		config.RuntimeHome = filepath.Join(h.UserHome, ".tenetora")
	}
	if h.RuntimeHome, err = NormalizePath(config.RuntimeHome, h.UserHome); err != nil {
		return h, err
	}
	if config.RegistryHome == "" {
		config.RegistryHome = h.RuntimeHome
	}
	if h.RegistryHome, err = NormalizePath(config.RegistryHome, h.UserHome); err != nil {
		return h, err
	}
	if h.LegacyHome, err = NormalizePath(filepath.Join(h.UserHome, ".agent-harness"), h.UserHome); err != nil {
		return h, err
	}
	for _, home := range []string{h.UserHome, h.OSUserHome, h.RuntimeHome, h.RegistryHome} {
		if home == filepath.Dir(home) {
			return h, errors.New("filesystem root cannot be a managed home")
		}
		if info, e := os.Lstat(home); e == nil && !info.IsDir() {
			return h, errors.New("managed home is not an ordinary directory")
		} else if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return h, e
		}
	}
	if h.RegistryHome == h.UserHome || h.RegistryHome == h.OSUserHome {
		return h, errors.New("registry storage cannot be the user home itself")
	}
	return h, nil
}

func normalizedHomes(h Homes) (Homes, error) {
	return ResolveHomes(Config{UserHome: h.UserHome, OSUserHome: h.OSUserHome, RuntimeHome: h.RuntimeHome, RegistryHome: h.RegistryHome})
}

// IsReservedProjectRoot classifies locators only; it grants no mutation rights.
func IsReservedProjectRoot(path string, homes Homes) bool {
	if path == "" || path == filepath.Dir(path) {
		return true
	}
	for _, reserved := range []string{homes.UserHome, homes.OSUserHome, homes.RuntimeHome, homes.RegistryHome, homes.LegacyHome, filepath.Join(homes.UserHome, ".tenetora")} {
		if path == reserved {
			return true
		}
	}
	if relative, err := filepath.Rel(path, homes.RegistryHome); err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
		return true
	}
	return false
}

func CanonicalProjectPath(raw string, homes Homes) (string, error) {
	h, err := normalizedHomes(homes)
	if err != nil {
		return "", err
	}
	path, err := NormalizePath(raw, h.UserHome)
	if err != nil {
		return "", err
	}
	if IsReservedProjectRoot(path, h) {
		return "", errors.New("reserved home or ancestor cannot be a registered project")
	}
	if info, e := os.Lstat(path); e == nil && !info.IsDir() {
		return "", errors.New("project registry locator is not a directory")
	} else if e != nil && !errors.Is(e, fs.ErrNotExist) {
		return "", e
	}
	return path, nil
}

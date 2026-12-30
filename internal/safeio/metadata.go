package safeio

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// RootInfo reports the descriptor-pinned root, not a fresh path lookup.
func (s *Store) RootInfo() (fs.FileInfo, error) { return s.root.Stat(".") }

// StatWithinRoot follows user-data aliases through the pinned root, without
// opening their contents. Governance readers still use EntryKind/ReadFile.
// User safety filenames need not be portable execution-state device names.
func (s *Store) StatWithinRoot(relative string) (fs.FileInfo, error) {
	if relative == "" || strings.ContainsAny(relative, "\\\x00") || strings.HasPrefix(relative, "/") {
		return nil, errors.New("invalid user-data relative path")
	}
	pending := strings.Split(relative, "/")
	for _, part := range pending {
		if part == "" || part == "." || part == ".." {
			return nil, errors.New("noncanonical user-data path")
		}
	}
	resolved := []string{}
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(resolved) == 0 {
				return nil, errors.New("user-data alias escapes project")
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		candidate := strings.Join(append(append([]string{}, resolved...), part), "/")
		info, err := s.root.Lstat(filepath.FromSlash(candidate))
		if errors.Is(err, fs.ErrNotExist) {
			// Keep unresolved suffixes: later parent segments may still escape the
			// selected root or return to an existing alias. No file content is opened.
			resolved = append(resolved, part)
			if len(pending) == 0 {
				return nil, fs.ErrNotExist
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, part)
			if len(pending) == 0 {
				return info, nil
			}
			continue
		}
		links++
		if links > 40 {
			return nil, errors.New("too many user-data aliases")
		}
		target, err := s.root.Readlink(filepath.FromSlash(candidate))
		if err != nil {
			return nil, err
		}
		if filepath.IsAbs(target) {
			// Absolute internal aliases are valid user safety data. Bind the root's
			// current name before converting the target back to pinned-root relative.
			opened, err := s.root.Stat(".")
			if err != nil {
				return nil, err
			}
			live, err := os.Stat(s.path)
			if err != nil || !os.SameFile(opened, live) {
				return nil, errors.New("selected project root moved")
			}
			rootName := filepath.ToSlash(s.path)
			absolute := filepath.ToSlash(target)
			if absolute == rootName {
				target = "."
			} else if strings.HasPrefix(absolute, rootName+"/") {
				target = strings.TrimPrefix(absolute, rootName+"/")
			} else {
				return nil, errors.New("user-data alias escapes project")
			}
		} else {
			target = strings.Join(append(append([]string{}, resolved...), filepath.ToSlash(target)), "/")
		}

		resolved = nil
		if target != "." {
			pending = append(strings.Split(target, "/"), pending...)
		}
	}
	return s.root.Stat(".")
}

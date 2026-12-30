package governance

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

var excludedParts = map[string]bool{".codegraph": true, ".git": true, ".gradle": true, ".harness": true, ".tenetora": true, ".idea": true, ".venv": true, ".vscode": true, "__pycache__": true, "build": true, "dist": true, "node_modules": true, "target": true, "venv": true}
var runtimeFile = lazypattern.New(`(?i)^(?:\.machine(?:[-_].*)?\.json|\..*(?:-cache|cache-.*|activations?|runtime.*)\.json|\..*-state\.json)$`)

func excludedProjectPath(relative string) bool {
	for _, part := range strings.Split(relative, "/") {
		lower := strings.ToLower(part)
		if excludedParts[lower] || strings.HasPrefix(lower, ".tenetora") {
			return true
		}
	}
	return false
}
func privateToolConfig(relative string) bool {
	return strings.EqualFold(relative, ".claude/settings.local.json")
}
func sensitiveProjectFile(relative string) bool {
	name := strings.ToLower(path.Base(relative))
	suffix := strings.ToLower(path.Ext(name))
	return name == ".env" || strings.HasPrefix(name, ".env.") || strings.HasSuffix(name, "_rsa") || strings.HasSuffix(name, "_dsa") || slices.Contains([]string{".key", ".pem", ".p12", ".pfx"}, suffix)
}
func protectedProjectPath(relative string, protected []string) bool {
	for _, item := range protected {
		if relative == item || strings.HasPrefix(relative, item+"/") {
			return true
		}
	}
	return false
}

type projectInventory struct {
	Files      []string
	Units      []FactUnit
	Protection localenv.Snapshot
}

func inventoryProject(ctx context.Context, root string, store *safeio.Store) (projectInventory, error) {
	result := projectInventory{Files: []string{}, Units: []FactUnit{}}
	protection, err := localenv.ReadSnapshot(store)
	if err != nil {
		return result, err
	}
	result.Protection = protection
	git, err := source.CaptureLifecycleFiles(ctx, root)
	if err != nil {
		return result, err
	}
	boundaries := map[string]string{}
	for _, relative := range git.Gitlinks {
		boundaries[relative] = "git-index"
	}
	for _, relative := range git.Nested {
		boundaries[relative] = "nested-repository"
	}
	raw, err := store.ReadFile(".gitmodules", 1024*1024)
	if err == nil {
		declared, err := source.ParseLifecycleSubmodules(ctx, root, raw)
		if err != nil {
			return result, err
		}
		for _, relative := range declared {
			if mode, err := store.EntryKind(relative); err == nil && mode.IsDir() {
				if _, exists := boundaries[relative]; !exists {
					boundaries[relative] = "worktree-declaration"
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return result, errors.New("worktree submodule declaration is unsafe or unreadable")
	}
	addBoundary := func(relative, basis string) {
		if _, exists := boundaries[relative]; !exists {
			boundaries[relative] = basis
		}
	}
	insideBoundary := func(relative string) bool {
		for boundary := range boundaries {
			if relative == boundary || strings.HasPrefix(relative, boundary+"/") {
				return true
			}
		}
		return false
	}
	checkedAncestors := map[string]bool{}
	inspectAncestors := func(relative string) {
		parts := strings.Split(relative, "/")
		for n := 1; n < len(parts); n++ {
			directory := strings.Join(parts[:n], "/")
			if checkedAncestors[directory] {
				continue
			}
			checkedAncestors[directory] = true
			if _, err := store.EntryKind(directory + "/.git"); err == nil {
				addBoundary(directory, "nested-repository")
				return
			} else if !errors.Is(err, fs.ErrNotExist) {
				addBoundary(directory, "nested-repository-unsafe")
				return
			}
		}
	}
	if git.Git {
		for _, relative := range git.Paths {
			if excludedProjectPath(relative) || privateToolConfig(relative) || protectedProjectPath(relative, protection.Paths) || runtimeFile.MatchString(path.Base(relative)) || insideBoundary(relative) {
				continue
			}
			inspectAncestors(relative)
			if insideBoundary(relative) {
				continue
			}
			if mode, err := store.SourceKind(relative); err == nil && mode.IsRegular() {
				result.Files = append(result.Files, relative)
			}
		}
	} else {
		pending := []string{""}
		count := 0
		for len(pending) > 0 {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			directory := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			var entries []fs.DirEntry
			if directory == "" {
				entries, err = store.ReadRootDirBounded(ctx, 10000-count)
			} else {
				entries, err = store.ReadDirBounded(ctx, directory, 10000-count)
			}
			if err != nil {
				return result, errors.New("project inventory exceeds limits or contains an unreadable directory")
			}
			for _, entry := range entries {
				count++
				if count > 10000 {
					return result, errors.New("project inventory exceeds entry bound")
				}
				relative := entry.Name()
				if directory != "" {
					relative = directory + "/" + entry.Name()
				}
				if excludedProjectPath(relative) || privateToolConfig(relative) || protectedProjectPath(relative, protection.Paths) || insideBoundary(relative) {
					continue
				}
				mode, err := store.EntryKind(relative)
				if err != nil {
					continue
				}
				if mode.IsDir() {
					if _, err := store.EntryKind(relative + "/.git"); err == nil {
						addBoundary(relative, "nested-repository")
						continue
					}
					if sensitiveProjectFile(relative) {
						continue
					}
					if strings.Count(relative, "/") >= 64 {
						return result, errors.New("project inventory exceeds depth bound")
					}
					pending = append(pending, relative)
				} else if mode.IsRegular() && !runtimeFile.MatchString(entry.Name()) {
					result.Files = append(result.Files, relative)
				}
			}
		}
	}
	for relative, basis := range boundaries {
		governance := "absent"
		if mode, err := store.EntryKind(relative + "/.tenetora"); err == nil && mode.IsDir() {
			governance = "present"
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			governance = "unsafe"
		}
		kind := "git-submodule"
		if strings.HasPrefix(basis, "nested-repository") {
			kind = "git-repository"
		}
		result.Units = append(result.Units, FactUnit{relative, kind, governance, true, basis})
	}
	slices.Sort(result.Files)
	result.Files = slices.Compact(result.Files)
	slices.SortFunc(result.Units, func(a, b FactUnit) int { return strings.Compare(a.Path, b.Path) })
	return result, ctx.Err()
}

func repositoryFactUnits(ctx context.Context, root string, store *safeio.Store) ([]FactUnit, error) {
	result := []FactUnit{}
	boundaries := map[string]string{}
	indexed, err := source.LifecycleGitlinks(ctx, root)
	if err != nil {
		return nil, err
	}
	for _, relative := range indexed {
		boundaries[relative] = "git-index"
	}
	raw, err := store.ReadFile(".gitmodules", 1024*1024)
	if err == nil {
		declared, err := source.ParseLifecycleSubmodules(ctx, root, raw)
		if err != nil {
			return nil, err
		}
		for _, relative := range declared {
			if mode, err := store.EntryKind(relative); err == nil && mode.IsDir() {
				if _, exists := boundaries[relative]; !exists {
					boundaries[relative] = "worktree-declaration"
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("unsafe worktree submodule declaration")
	}
	for relative, basis := range boundaries {
		governance := "absent"
		if mode, err := store.EntryKind(relative + "/.tenetora"); err == nil && mode.IsDir() {
			governance = "present"
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			governance = "unsafe"
		}
		result = append(result, FactUnit{relative, "git-submodule", governance, true, basis})
	}
	slices.SortFunc(result, func(a, b FactUnit) int { return strings.Compare(a.Path, b.Path) })
	return result, ctx.Err()
}

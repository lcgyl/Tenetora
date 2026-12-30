package governance

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type treeEntry struct {
	Path string
	Mode fs.FileMode
}

// inspectTree is a metadata-only safety inventory. Canonical ephemeral cache
// contents are not governance inputs; their roots must still be ordinary dirs.
// Legacy caches remain part of the source tree until explicit migration review.
func inspectTree(ctx context.Context, store *safeio.Store, directory string, excludeEphemeral bool) ([]treeEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if directory != Canonical && directory != Legacy {
		return nil, errors.New("unsupported governance tree")
	}
	return inspectTreeAt(ctx, store, directory, excludeEphemeral)
}

// inspectTreeAt is also used for exact private copies of a selected legacy
// tree. Callers bind the destination to an authenticated migration transaction.
func inspectTreeAt(ctx context.Context, store *safeio.Store, directory string, excludeEphemeral bool) ([]treeEntry, error) {
	if !validReference(directory) {
		return nil, errors.New("invalid governance tree path")
	}
	mode, err := store.EntryKind(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return []treeEntry{}, nil
	}
	if err != nil || !mode.IsDir() {
		return nil, errors.New("governance root is missing, redirected or not a directory")
	}
	const maxEntries = 10000
	pending := []string{directory}
	result := []treeEntry{}
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		entries, err := store.ReadDirModesBounded(ctx, current, maxEntries-len(result))
		if err != nil {
			return nil, errors.New("governance inventory is unreadable or exceeds its entry bound")
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			relative := current + "/" + entry.Name()
			if !utf8.ValidString(relative) {
				return nil, errors.New("governance filename cannot be represented by the native transaction format")
			}
			mode := entry.Mode()
			result = append(result, treeEntry{relative, mode})
			if len(result) > maxEntries {
				return nil, errors.New("governance inventory exceeds its entry bound")
			}
			if mode.IsDir() {
				if directory == Canonical && current == directory && excludeEphemeral && (entry.Name() == ".cache" || entry.Name() == "tmp") {
					continue
				}
				if strings.Count(strings.TrimPrefix(relative, directory+"/"), "/") >= 63 {
					return nil, errors.New("governance inventory exceeds its depth bound")
				}
				pending = append(pending, relative)
			}
		}
	}
	slices.SortFunc(result, func(a, b treeEntry) int { return strings.Compare(a.Path, b.Path) })
	return result, ctx.Err()
}

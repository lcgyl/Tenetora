package environmentstatus

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type codexCacheAliasInput struct {
	path, targetPath string
	link             *safeio.LinkInputVersion
	target           *safeio.MetadataVersion
}

func (r *codexQueryRoot) checkCacheAliases(ctx context.Context) error {
	for _, a := range r.cacheAliases {
		if err := a.link.Check(ctx, r.store, a.path); err != nil {
			return err
		}
		if err := a.target.Check(ctx, r.store, a.targetPath); err != nil {
			return err
		}
	}
	return nil
}

// A cache alias is admitted only as a read-only observation of a direct
// sibling version directory. The private snapshot contains ordinary objects.
func (s *codexQuerySnapshot) copyCacheAlias(ctx context.Context, r *codexQueryRoot, cacheRoot, source, destination string, depth int, gitControl bool) (returned error) {
	if depth != 1 || filepath.ToSlash(filepath.Dir(source)) != cacheRoot {
		return safeio.ErrChanged
	}
	raw, link, err := r.store.SelectLinkInput(ctx, source)
	if err != nil {
		return err
	}
	retained := false
	var target *safeio.MetadataVersion
	defer func() {
		if !retained {
			returned = errors.Join(returned, link.Close())
			if target != nil {
				returned = errors.Join(returned, target.Close())
			}
		}
	}()
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n") {
		return safeio.ErrChanged
	}
	for _, part := range strings.Split(filepath.ToSlash(raw), "/") {
		if part == ".." {
			return safeio.ErrChanged
		}
	}
	cacheAbs := filepath.Join(r.store.Path(), filepath.FromSlash(cacheRoot))
	candidate := raw
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(cacheAbs, candidate)
	}
	relative, err := filepath.Rel(cacheAbs, filepath.Clean(candidate))
	if err != nil || !safeCodexQueryName(relative) || relative == filepath.Base(source) {
		return errors.Join(safeio.ErrChanged, err)
	}
	targetPath := filepath.ToSlash(filepath.Join(cacheRoot, relative))
	target, err = r.store.SelectMetadata(ctx, targetPath, safeio.MetadataObserve)
	if err != nil {
		return err
	}
	facts, err := target.Facts()
	if err != nil || facts.Kind != "directory" {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err = link.Check(ctx, r.store, source); err != nil {
		return err
	}
	if err = target.Check(ctx, r.store, targetPath); err != nil {
		return err
	}
	// Disable alias admission inside the selected version. Nested redirects and
	// chains are not part of the version-cache alias contract.
	if err = s.copyTree(ctx, r, targetPath, destination, depth, gitControl, ""); err != nil {
		return err
	}
	if err = link.Check(ctx, r.store, source); err != nil {
		return err
	}
	if err = target.Check(ctx, r.store, targetPath); err != nil {
		return err
	}
	r.cacheAliases = append(r.cacheAliases, codexCacheAliasInput{source, targetPath, link, target})
	retained = true
	s.paths = append(s.paths, codexQueryPath{original: filepath.Join(r.store.Path(), filepath.FromSlash(targetPath)), temporary: filepath.Join(s.queryHome, filepath.FromSlash(destination))})
	return nil
}

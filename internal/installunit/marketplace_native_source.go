package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) marketplaceNativeRetirement(i intent) bool {
	if i.Lifecycle != nil {
		return false
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return i.Claude != nil
	}
	if !codexGlobal(s.options.Tool, s.options.Scope) || i.Codex == nil {
		return false
	}
	return !codexCanonicalGlobal(s.options) || codexNativeRetirement(i)
}

// An original fallback link can point into the same native source namespace.
// Only its own exact prior file proofs matching the verified native renderer
// may remain there; recorded headers cannot authorize additional paths/bytes.
func (s *selected) requireMarketplaceNativeSourceBefore(ctx context.Context, current receipt, source sourceIdentity, relative string, expected []resource) error {
	wanted := map[string]resource{}
	directories := map[string]bool{relative: true}
	for _, item := range expected {
		if strings.HasPrefix(item.Path, relative+"/") {
			wanted[item.Path] = item
			for dir := path.Dir(item.Path); dir == relative || strings.HasPrefix(dir, relative+"/"); dir = path.Dir(dir) {
				directories[dir] = true
				if dir == relative {
					break
				}
			}
		}
	}
	allowed := map[string]bool{}
	for _, proof := range current.Resources {
		if !strings.HasPrefix(proof.Path, relative+"/") {
			continue
		}
		item, ok := wanted[proof.Path]
		if current.Revision == 0 || current.Source != source || current.Lifecycle == nil || len(current.Links) == 0 || current.Claude != nil || current.Codex != nil || !ok || proof.SHA != item.SHA256 || proof.Mode != item.Mode {
			return ErrConflict
		}
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return err
		}
		allowed[proof.Path], allowed[proof.Anchor], allowed[proof.Temporary] = true, true, true
	}
	return s.marketplacePrivateTreeDirectories(ctx, relative, allowed, directories, len(allowed) == 0)
}

func (s *selected) marketplacePrivateTree(ctx context.Context, relative string, allowed map[string]bool, empty bool) error {
	return s.marketplacePrivateTreeDirectories(ctx, relative, allowed, nil, empty)
}

func (s *selected) marketplacePrivateTreeDirectories(ctx context.Context, relative string, allowed map[string]bool, expectedDirectories map[string]bool, empty bool) error {
	directories := map[string]bool{relative: true}
	for name := range expectedDirectories {
		directories[name] = true
	}
	for name := range allowed {
		for dir := path.Dir(name); dir == relative || strings.HasPrefix(dir, relative+"/"); dir = path.Dir(dir) {
			directories[dir] = true
			if dir == relative {
				break
			}
		}
	}
	count := 0
	var walk func(string, bool) error
	walk = func(name string, allowAbsent bool) error {
		count++
		if count > 512 || !empty && !directories[name] {
			return ErrConflict
		}
		meta, err := s.target.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if allowAbsent && recoveryInputMissing(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer meta.Close()
		facts, err := meta.Facts()
		if err != nil || !privateFactsMatch(facts, "directory", 0700) {
			return errors.Join(ErrConflict, err)
		}
		entries, err := s.target.ReadDirBounded(ctx, name, 512)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			key := path.Join(name, entry.Name())
			if entry.Type()&fs.ModeSymlink != 0 {
				return ErrConflict
			}
			if entry.IsDir() {
				if err := walk(key, false); err != nil {
					return err
				}
				continue
			}
			count++
			if count > 512 || empty || !entry.Type().IsRegular() || !allowed[key] {
				return ErrConflict
			}
			file, err := s.target.SelectMetadata(ctx, key, safeio.MetadataPrivateOwned)
			if err != nil {
				return err
			}
			facts, err := file.Facts()
			checkErr := file.Check(ctx, s.target, key)
			closeErr := file.Close()
			if err != nil || !privateFactsMatch(facts, "file", 0600) || checkErr != nil || closeErr != nil {
				return errors.Join(ErrConflict, err, checkErr, closeErr)
			}
		}
		return meta.CheckDirectory(ctx, s.target, name)
	}
	return walk(relative, empty)
}

func windowsMarketplaceRetirementChangesShape(changes []lifecycleModeChange) bool {
	if len(changes) > 9 {
		return false
	}
	seen := map[string]bool{}
	for _, c := range changes {
		if seen[c.Path] || c.FromKind != "symlink" || c.ToKind != "retired" || c.BeforeLink == nil || c.BeforeDirectoryID != "" || c.CreatedDirectory != nil {
			return false
		}
		seen[c.Path] = true
	}
	return true
}

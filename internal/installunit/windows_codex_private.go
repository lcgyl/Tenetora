package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) requireEmptyCodexNativeTree(ctx context.Context, relative string) error {
	if runtime.GOOS != "windows" {
		return s.requireEmptyNativeTree(ctx, relative)
	}
	return s.windowsCodexPrivateTree(ctx, relative, nil, true)
}

// Only the package roots are private. The selected SDK profile and ordinary
// shared TOML/project ancestors keep their existing authored-input policy.
func (s *selected) windowsCodexPrivateTree(ctx context.Context, relative string, allowed map[string]bool, empty bool) error {
	directories := map[string]bool{relative: true}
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

func (s *selected) verifyWindowsCodexInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.Codex == nil {
		return nil
	}
	for _, root := range []string{r.Codex.SourceRoot, r.Codex.CacheRoot} {
		allowed := map[string]bool{}
		for _, p := range append(append([]safeio.PublicationProof(nil), r.Resources...), extras...) {
			if strings.HasPrefix(p.Path, root+"/") {
				allowed[p.Path], allowed[p.Anchor], allowed[p.Temporary] = true, true, true
			}
		}
		if err := s.windowsCodexPrivateTree(ctx, root, allowed, false); err != nil {
			return err
		}
	}
	return nil
}

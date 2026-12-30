package governance

import (
	"context"
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

func migrationOuterIgnoreInputs(store *safeio.Store) ([]legacyFile, error) {
	paths := []string{".gitignore"}
	if mode, err := store.EntryKind(".git"); err == nil && mode.IsDir() {
		paths = append(paths, ".git/info/exclude")
	}
	result := []legacyFile{}
	for _, relative := range paths {
		raw, mode, exists, err := readInitVersion(store, relative)
		if err != nil {
			return nil, err
		}
		if !exists {
			result = append(result, legacyFile{Path: relative})
			continue
		}
		result = append(result, legacyFile{Path: relative, Raw: raw, Mode: mode})
	}
	return result, nil
}
func checkMigrationOuterIgnoreInputs(store *safeio.Store, expected []legacyFile) error {
	return checkMigrationOuterIgnoreWithExclude(store, expected, "")
}

func checkMigrationOuterIgnoreWithExclude(store *safeio.Store, expected []legacyFile, gitExclude string) error {
	actual, err := migrationOuterIgnoreInputs(store)
	if err != nil || len(actual) != len(expected) {
		return errors.New("outer Git privacy policy changed during migration")
	}
	for n, file := range actual {
		if gitExclude != "" && filepath.Join(store.Path(), filepath.FromSlash(file.Path)) == gitExclude {
			continue
		}
		before := expected[n]
		if file.Path != before.Path || file.Mode != before.Mode || digest(file.Raw) != digest(before.Raw) || (file.Raw == nil) != (before.Raw == nil) {
			return errors.New("outer Git privacy policy changed during migration")
		}
	}
	return nil
}

// Explicit caller-fenced policy inputs are transaction targets whose original
// versions were captured by the planner. Validate them before and after our
// publications; the canonical root ignore has its own preparation fence.
func checkMigrationWriteVersions(ctx context.Context, store *safeio.Store, writes []initWrite, own map[string]string) error {
	for _, write := range writes {
		if write.Path == Canonical+"/.gitignore" {
			continue
		}
		expected, present, mode := write.Before, write.BeforePresent, write.BeforeMode
		if sha, changed := own[write.Path]; changed {
			if sha == "" {
				present = false
				expected = nil
				mode = 0
			} else {
				expected = write.After
				present = true
				mode = write.AfterMode
				if digest(expected) != sha {
					return errors.New("migration planned output changed")
				}
			}
		}
		raw, actualMode, exists, err := readInitExpectedVersion(ctx, store, write.Path, mode)
		if err != nil || exists != present || exists && (actualMode != mode || digest(raw) != digest(expected)) {
			return errors.New("migration captured target version changed")
		}
	}
	return nil
}

func migrationFencedWritePaths(writes []initWrite, additional []string) []string {
	paths := []string{}
	for _, write := range writes {
		paths = append(paths, write.Path)
	}
	paths = append(paths, additional...)
	slices.Sort(paths)
	return slices.Compact(paths)
}

func sortMigrationWrites(writes []initWrite) {
	slices.SortStableFunc(writes, func(a, b initWrite) int {
		if a.Path == Canonical+"/manifest.json" {
			return 1
		}
		if b.Path == Canonical+"/manifest.json" {
			return -1
		}
		if a.Delete != b.Delete {
			if a.Delete {
				return 1
			}
			return -1
		}
		if a.LegacyAdapter != b.LegacyAdapter {
			if a.LegacyAdapter {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Path, b.Path)
	})
}
func migrationWriteBounds(writes []initWrite) error {
	total := 0
	for _, write := range writes {
		if len(write.Before) > maxInitFileBytes || len(write.After) > maxInitFileBytes {
			return errors.New("migration file exceeds native transaction bound")
		}
		total += len(write.Before)
		if !write.Delete {
			total += len(write.After)
		}
	}
	if len(writes) > 512 || total > 32*1024*1024 {
		return errors.New("migration exceeds native transaction resource bound")
	}
	return nil
}
func escapedIgnoreLeaf(name string) string {
	return strings.NewReplacer("\\", "\\\\", "[", "\\[", "]", "\\]", "*", "\\*", "?", "\\?", "#", "\\#", "!", "\\!").Replace(name)
}

// The Git engine determines source privacy. Ignore rules are preserved and a
// literal target rule is added at the target directory, before its data write.
func preserveMigratedSkillPrivacy(ctx context.Context, store *safeio.Store, writes *[]initWrite, ownedSourcePaths []string, indices ...*source.LifecyclePrivacyIndex) error {
	return preserveMigratedSkillPrivacyWithExclude(ctx, store, writes, ownedSourcePaths, "", indices...)
}

func preserveMigratedSkillPrivacyWithExclude(ctx context.Context, store *safeio.Store, writes *[]initWrite, ownedSourcePaths []string, gitExclude string, indices ...*source.LifecyclePrivacyIndex) error {
	sources := []string{}
	for _, write := range *writes {
		if write.legacySkillSource != "" {
			sources = append(sources, write.legacySkillSource)
		}
	}
	if len(sources) == 0 {
		return nil
	}
	observation, err := source.ObserveLifecyclePrivacyWithRepositoryExclude(ctx, store.Path(), sources, migrationFencedWritePaths(*writes, ownedSourcePaths), gitExclude)
	if err != nil {
		return err
	}
	private := observation.Private
	for n := 0; n < len(*writes); n++ {
		write := (*writes)[n]
		if write.legacySkillSource == "" || !private[write.legacySkillSource] {
			continue
		}
		tracked, err := source.LifecycleTracked(ctx, store.Path(), write.Path)
		if err != nil {
			return err
		}
		if tracked {
			return errors.New("private migrated skill target is already tracked; preserve the index and review its privacy before migration")
		}
		(*writes)[n].PreservePrivate = true
		ignore := path.Dir(write.Path) + "/.gitignore"
		index := -1
		for m, candidate := range *writes {
			if candidate.Path == ignore {
				index = m
				break
			}
		}
		if index < 0 {
			raw, mode, exists, err := readInitVersion(store, ignore)
			if err != nil {
				return err
			}
			afterMode := mode
			if !exists {
				afterMode = 0600
			}
			*writes = append(*writes, initWrite{Path: ignore, Before: raw, After: append([]byte{}, raw...), BeforePresent: exists, BeforeMode: mode, AfterMode: afterMode})
			index = len(*writes) - 1
		}
		current := (*writes)[index].After
		if len(current) > 0 && current[len(current)-1] != '\n' {
			current = append(current, '\n')
		}
		current = append(current, []byte("# Preserve private migrated skill\n/"+escapedIgnoreLeaf(path.Base(write.Path))+"\n.tenetora-init-pub-*\n.tenetora-write-*\n.tenetora-remove-*\n")...)
		(*writes)[index].After = current
	}
	sortMigrationWrites(*writes)
	if err := migrationWriteBounds(*writes); err != nil {
		return err
	}
	// Privacy planning can add a target-directory ignore file. Capture its
	// explicit before-version as a fenced target, then freeze the final policy
	// observation; changes to the derived source decision require replanning.
	final, err := source.ObserveLifecyclePrivacyWithRepositoryExclude(ctx, store.Path(), sources, migrationFencedWritePaths(*writes, ownedSourcePaths), gitExclude)
	if err != nil {
		return err
	}
	if final.Index.SHA != observation.Index.SHA {
		return errors.New("source index changed while planning private migration")
	}
	for _, relative := range sources {
		if final.Private[relative] != private[relative] {
			return errors.New("source privacy changed while planning migration")
		}
	}
	for _, index := range indices {
		if index != nil {
			*index = final.Index
		}
	}
	return nil
}

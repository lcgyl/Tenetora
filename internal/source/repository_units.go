package source

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// RepositoryUnit is a live observation, never a verification declaration.
// Only actual index gitlinks create units; logical modules are separate data.
type RepositoryUnit struct {
	PreviousMode   string   `json:"previous_mode"`
	IndexedMode    string   `json:"indexed_mode"`
	PreviousObject string   `json:"previous_object"`
	IndexedObject  string   `json:"indexed_object"`
	Path           string   `json:"gitlink_path"`
	Pointer        string   `json:"indexed_pointer"`
	Previous       string   `json:"previous_pointer"`
	Change         string   `json:"change"`
	Head           string   `json:"worktree_head"`
	ChildSHA256    string   `json:"child_root_sha256"`
	Initialized    bool     `json:"initialized"`
	Reachable      bool     `json:"target_reachable"`
	Dirty          []string `json:"dirty_paths"`
	Problems       []string `json:"problems"`
	Root           string   `json:"-"`
}
type RepositoryUnitsSnapshot struct {
	Format        string           `json:"format"`
	ProjectSHA256 string           `json:"project_sha256"`
	TargetSHA256  string           `json:"target_sha256"`
	CommonSHA256  string           `json:"git_common_sha256"`
	Parents       []string         `json:"parents"`
	Units         []RepositoryUnit `json:"units"`
	Conflicts     []string         `json:"conflicts"`
	SubjectSHA256 string           `json:"subject_sha256"`
	Root          string           `json:"-"`
}

func repositoryPointer(value string) bool {
	return objectID.MatchString(value) && strings.Trim(value, "0") != ""
}

func indexRepositoryObjects(ctx context.Context, root string) (map[string]GuardObject, map[string]bool, error) {
	raw, err := gitContext(ctx, root, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, nil, err
	}
	objects := map[string]GuardObject{}
	conflicts := map[string]bool{}
	seen := map[string]bool{}
	count := 0
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		count++
		if count > 10000 {
			return nil, nil, errors.New("repository unit index exceeds bound")
		}
		header, name, ok := strings.Cut(string(record), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || !CanonicalGitPath(name) || !repositoryPointer(fields[1]) || !strings.Contains("|100644|100755|120000|160000|", "|"+fields[0]+"|") || !strings.Contains("|0|1|2|3|", "|"+fields[2]+"|") {
			return nil, nil, errors.New("repository unit index record is invalid")
		}
		key := name + "\x00" + fields[2]
		if seen[key] {
			return nil, nil, errors.New("duplicate repository unit index stage")
		}
		seen[key] = true
		if fields[2] != "0" {
			conflicts[name] = conflicts[name] || fields[0] == "160000"
			continue
		}
		if fields[0] == "160000" && !contentPath(name) {
			return nil, nil, errors.New("repository unit path is reserved or unsafe")
		}
		kind := map[string]string{"100644": "file", "100755": "file", "120000": "symlink", "160000": "submodule"}[fields[0]]
		objects[name] = GuardObject{Kind: kind, Mode: fields[0], OID: fields[1]}
	}
	for name := range conflicts {
		delete(objects, name)
	}
	return objects, conflicts, ctx.Err()
}

func childDirtyPaths(ctx context.Context, root string) ([]string, error) {
	raw, err := gitContext(ctx, root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none")
	if err != nil {
		return nil, err
	}
	fields := bytes.Split(raw, []byte{0})
	names := map[string]bool{}
	add := func(name string, untracked bool) error {
		if !CanonicalGitPath(name) {
			return errors.New("child dirty path is invalid")
		}
		// New local Go evidence is not business dirt. Tracked state edits are still
		// reported; this never hides a tracked runtime-state change from a guard.
		if untracked && privateStatePath(name) {
			return nil
		}
		names[name] = true
		if len(names) > 10000 {
			return errors.New("child dirty inventory exceeds bound")
		}
		return nil
	}
	for index := 0; index < len(fields); index++ {
		record := fields[index]
		if len(record) == 0 {
			continue
		}
		if len(record) < 4 || record[2] != ' ' {
			return nil, errors.New("child status record is invalid")
		}
		status := string(record[:2])
		if err := add(string(record[3:]), status == "??"); err != nil {
			return nil, err
		}
		if strings.ContainsAny(status, "RC") {
			index++
			if index >= len(fields) || len(fields[index]) == 0 {
				return nil, errors.New("child rename status lacks source path")
			}
			if err := add(string(fields[index]), false); err != nil {
				return nil, err
			}
		}
	}
	result := []string{}
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, ctx.Err()
}

func inspectRepositoryChild(ctx context.Context, parent string, store *safeio.Store, unit RepositoryUnit) RepositoryUnit {
	unit.Dirty, unit.Problems = []string{}, []string{}
	mode, err := store.EntryKind(unit.Path)
	if errors.Is(err, fs.ErrNotExist) {
		unit.Problems = append(unit.Problems, "child-worktree-missing")
		return unit
	}
	if err != nil || !mode.IsDir() {
		unit.Problems = append(unit.Problems, "child-worktree-unsafe")
		return unit
	}
	child := filepath.Join(parent, filepath.FromSlash(unit.Path))
	childStore, err := safeio.Open(child)
	if err != nil {
		unit.Problems = append(unit.Problems, "child-worktree-unavailable")
		return unit
	}
	defer childStore.Close()
	// Gitfile metadata is allowed for real linked worktrees/submodules, while a
	// symlink cannot silently redirect the selected child repository.
	if _, err := childStore.EntryKind(".git"); err != nil {
		unit.Problems = append(unit.Problems, "child-git-metadata-missing-or-unsafe")
		return unit
	}
	top, err := gitContext(ctx, child, "rev-parse", "--show-toplevel")
	canonical, canonicalErr := canonicalDirectory(strings.TrimSpace(string(top)))
	if err != nil || canonicalErr != nil || canonical != child {
		unit.Problems = append(unit.Problems, "child-git-root-mismatch")
		return unit
	}
	head, err := gitContext(ctx, child, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil || !repositoryPointer(strings.TrimSpace(string(head))) {
		unit.Problems = append(unit.Problems, "child-head-unavailable")
		return unit
	}
	unit.Root, unit.ChildSHA256, unit.Initialized = child, childStore.Fingerprint(), true
	unit.Head = strings.TrimSpace(string(head))
	pointer := unit.Pointer
	if pointer == "" {
		pointer = unit.Previous
	}
	if _, err := gitContext(ctx, child, "cat-file", "-e", pointer+"^{commit}"); err == nil {
		_, ancestorErr := gitContext(ctx, child, "merge-base", "--is-ancestor", pointer, "HEAD")
		unit.Reachable = ancestorErr == nil
		if !unit.Reachable {
			unit.Problems = append(unit.Problems, "child-target-unreachable")
		}
	} else {
		unit.Problems = append(unit.Problems, "child-target-unreachable")
	}
	if unit.Head != pointer {
		unit.Problems = append(unit.Problems, "child-head-mismatch")
	}
	dirty, err := childDirtyPaths(ctx, child)
	if err != nil {
		unit.Problems = append(unit.Problems, "child-status-unavailable")
	} else {
		unit.Dirty = dirty
		if len(dirty) > 0 {
			unit.Problems = append(unit.Problems, "child-worktree-dirty")
		}
	}
	return unit
}

func captureRepositoryUnitsOnce(ctx context.Context, project, requested string) (RepositoryUnitsSnapshot, error) {
	project, target, common, parents, err := guardIndexRepository(ctx, project, requested)
	if err != nil {
		return RepositoryUnitsSnapshot{}, err
	}
	value := RepositoryUnitsSnapshot{Format: "tenetora-go-repository-subject-v1", ProjectSHA256: reviewHash([]byte(project)), TargetSHA256: reviewHash([]byte(target)), CommonSHA256: reviewHash([]byte(common)), Root: target, Units: []RepositoryUnit{}, Conflicts: []string{}}
	value.Parents = parents
	current, conflicts, err := indexRepositoryObjects(ctx, target)
	if err != nil {
		return value, err
	}

	previous := map[string]GuardObject{}
	if len(parents) > 0 {
		head := parents[0]
		if !repositoryPointer(head) {
			return value, errors.New("repository unit comparison commit is invalid")
		}
		objects, err := readGuardTree(ctx, target, head+"^{commit}")
		if err != nil {
			return value, err
		}
		previous = objects
	}
	paths := map[string]bool{}
	for path, object := range current {
		if object.Kind == "submodule" {
			paths[path] = true
		}
	}
	for path, object := range previous {
		if object.Kind == "submodule" {
			paths[path] = true
		}
	}
	// Non-gitlink conflicts outside the unit boundary are not unit evidence.
	// A prior gitlink conflict remains relevant even after a type change.
	for name, isLink := range conflicts {
		if isLink || paths[name] {
			value.Conflicts = append(value.Conflicts, name)
		}
	}
	sort.Strings(value.Conflicts)
	if len(paths) > 128 {
		return value, errors.New("repository unit count exceeds bound")
	}
	ordered := []string{}
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)
	store, err := safeio.Open(target)
	if err != nil {
		return value, err
	}
	defer store.Close()
	for _, path := range ordered {
		if err := ctx.Err(); err != nil {
			return value, err
		}
		if !contentPath(path) {
			return value, errors.New("repository unit prior path is reserved or unsafe")
		}
		old, new := previous[path], current[path]
		unit := RepositoryUnit{Path: path, PreviousMode: old.Mode, IndexedMode: new.Mode, PreviousObject: old.OID, IndexedObject: new.OID, Change: "unchanged"}
		if old.Kind == "submodule" {
			unit.Previous = old.OID
		}
		if new.Kind == "submodule" {
			unit.Pointer = new.OID
		}
		switch {
		case old.Mode != "" && new.Mode != "" && old.Kind != new.Kind:
			unit.Change = "changed"
		case new.Mode == "":
			unit.Change = "deleted"
		case old.Mode == "":
			unit.Change = "added"
		case unit.Pointer != unit.Previous:
			unit.Change = "updated"
		}
		value.Units = append(value.Units, inspectRepositoryChild(ctx, target, store, unit))
	}
	value.SubjectSHA256 = reviewJSON(struct {
		Project, Target, Common string
		Parents                 []string
		Units                   []RepositoryUnit
		Conflicts               []string
	}{value.ProjectSHA256, value.TargetSHA256, value.CommonSHA256, value.Parents, value.Units, value.Conflicts})
	return value, ctx.Err()
}

// CaptureRepositoryUnits is a read-only observation of actual Git boundaries.
// It invokes no child verification commands and records no execution authority.
// Original and final complete captures must agree, including child state.
func CaptureRepositoryUnits(ctx context.Context, project, requested string) (RepositoryUnitsSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	first, err := captureRepositoryUnitsOnce(ctx, project, requested)
	if err != nil {
		return first, err
	}
	last, err := captureRepositoryUnitsOnce(ctx, project, requested)
	if err != nil {
		return last, err
	}
	if first.SubjectSHA256 != last.SubjectSHA256 || !reflect.DeepEqual(first, last) {
		return RepositoryUnitsSnapshot{}, errors.New("repository units changed during inspection")
	}
	return last, ctx.Err()
}

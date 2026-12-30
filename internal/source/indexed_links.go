package source

import (
	"context"
	"errors"
	"reflect"
	"sort"
)

// IndexedLinksSnapshot contains actual stage-zero gitlink pointers, independent
// of working child HEAD/content. It is a subject observation, never evidence.
type IndexedLinksSnapshot struct {
	Project     string            `json:"project_sha256"`
	Target      string            `json:"target_sha256"`
	Common      string            `json:"git_common_sha256"`
	Pointers    map[string]string `json:"gitlinks"`
	Conflicts   []string          `json:"conflicts"`
	Fingerprint string            `json:"subject_sha256"`
	Root        string            `json:"-"`
}

func indexedLinksOnce(ctx context.Context, root string) (IndexedLinksSnapshot, error) {
	project, target, common, err := guardRoots(ctx, root, "")
	if err != nil {
		return IndexedLinksSnapshot{}, err
	}
	objects, conflicts, err := indexRepositoryObjects(ctx, target)
	if err != nil {
		return IndexedLinksSnapshot{}, err
	}
	value := IndexedLinksSnapshot{Project: reviewHash([]byte(project)), Target: reviewHash([]byte(target)), Common: reviewHash([]byte(common)), Pointers: map[string]string{}, Conflicts: []string{}, Root: target}
	for path, object := range objects {
		if object.Kind == "submodule" {
			value.Pointers[path] = object.OID
		}
	}
	for path, isLink := range conflicts {
		if isLink {
			value.Conflicts = append(value.Conflicts, path)
		}
	}
	sort.Strings(value.Conflicts)
	if len(value.Pointers) > 128 {
		return value, errors.New("indexed gitlink count exceeds bound")
	}
	value.Fingerprint = reviewJSON(struct {
		Project, Target, Common string
		Pointers                map[string]string
		Conflicts               []string
	}{value.Project, value.Target, value.Common, value.Pointers, value.Conflicts})
	return value, ctx.Err()
}
func CaptureIndexedLinks(ctx context.Context, root string) (IndexedLinksSnapshot, error) {
	first, err := indexedLinksOnce(ctx, root)
	if err != nil {
		return first, err
	}
	last, err := indexedLinksOnce(ctx, root)
	if err != nil {
		return last, err
	}
	if !reflect.DeepEqual(first, last) {
		return IndexedLinksSnapshot{}, errors.New("indexed gitlinks changed during capture")
	}
	return last, ctx.Err()
}

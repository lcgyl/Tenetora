package source

import (
	"bytes"
	"context"
	"errors"
	"sort"
)

type PlanningWorktree struct {
	Root            string                 `json:"-"`
	ProjectSHA256   string                 `json:"project_sha256"`
	TargetSHA256    string                 `json:"target_sha256"`
	CommonSHA256    string                 `json:"git_common_sha256"`
	Changed         []string               `json:"changed_paths"`
	SubjectSHA256   string                 `json:"subject_sha256"`
	Current         ContentSnapshot        `json:"-"`
	PreviousObjects map[string]GuardObject `json:"-"`
}

// CapturePlanningWorktree observes HEAD/worktree/untracked names, without
// staging, running project checks, or writing state. Git targets retain the
// guard's governed/common-directory boundary rather than crossing repositories.
func CapturePlanningWorktree(ctx context.Context, project, requested string) (PlanningWorktree, error) {
	project, target, common, err := guardRoots(ctx, project, requested)
	if err != nil {
		return PlanningWorktree{}, err
	}
	value := PlanningWorktree{Root: target, ProjectSHA256: reviewHash([]byte(project)), TargetSHA256: reviewHash([]byte(target)), CommonSHA256: reviewHash([]byte(common)), Changed: []string{}}
	names := map[string]bool{}
	for _, args := range [][]string{{"diff", "--no-renames", "--ignore-submodules=none", "--name-only", "-z", "HEAD", "--"}, {"ls-files", "--others", "--exclude-standard", "-z"}} {
		raw, err := gitContext(ctx, target, args...)
		if err != nil {
			return value, err
		}
		for _, name := range bytes.Split(raw, []byte{0}) {
			if len(name) == 0 {
				continue
			}
			path := string(name)
			if !contentPath(path) {
				if privateStatePath(path) {
					continue
				}
				return value, errors.New("planning worktree contains an unsafe source name")
			}
			names[path] = true
			if len(names) > 10000 {
				return value, errors.New("planning worktree path count exceeds bound")
			}
		}
	}
	for name := range names {
		value.Changed = append(value.Changed, name)
	}
	sort.Strings(value.Changed)
	current, err := CaptureWorktree(target, nil, nil)
	if err != nil {
		return value, err
	}
	value.Current = current
	previous, objects, err := guardInventory(ctx, target, "head")
	value.PreviousObjects = objects
	if err != nil {
		return value, err
	}
	value.SubjectSHA256 = reviewJSON(struct {
		Project, Target, Common, Content, Previous string
		Paths                                      []string
	}{value.ProjectSHA256, value.TargetSHA256, value.CommonSHA256, current.Fingerprint, previous.Fingerprint, value.Changed})
	return value, ctx.Err()
}

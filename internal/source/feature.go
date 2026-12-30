package source

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"strings"
)

type FeatureChanges struct {
	Head  string
	Paths []string
}

// CaptureFeatureChanges includes unstaged, staged, untracked and committed
// base-to-HEAD paths. It uses the same sanitized no-fetch Git boundary as
// production guards; reporting only the current dirty delta is insufficient.
func CaptureFeatureChanges(ctx context.Context, root, base string) (FeatureChanges, error) {
	value := FeatureChanges{Paths: []string{}}
	project, target, _, err := guardRoots(ctx, root, "")
	if err != nil || project != target {
		return value, errors.New("feature changes require the governed Git root")
	}
	head, err := gitContext(ctx, project, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return value, err
	}
	value.Head = strings.TrimSpace(string(head))
	if !objectID.MatchString(value.Head) || base != "" && !objectID.MatchString(base) {
		return value, errors.New("feature base or HEAD is invalid")
	}
	commands := [][]string{{"diff", "--name-only", "-z", "--no-renames"}, {"diff", "--cached", "--name-only", "-z", "--no-renames"}, {"ls-files", "--others", "--exclude-standard", "-z"}}
	if base != "" {
		commands = append(commands, []string{"diff", "--name-only", "-z", "--no-renames", base, "HEAD"})
	}
	seen := map[string]bool{}
	for _, argv := range commands {
		raw, err := gitContext(ctx, project, argv...)
		if err != nil {
			return value, err
		}
		for _, path := range bytes.Split(raw, []byte{0}) {
			if len(path) == 0 {
				continue
			}
			name := string(path)
			if !CanonicalGitPath(name) || len(seen) >= 10000 {
				return value, errors.New("feature change inventory is invalid or oversized")
			}
			seen[name] = true
		}
	}
	for path := range seen {
		value.Paths = append(value.Paths, path)
	}
	sort.Strings(value.Paths)
	return value, ctx.Err()
}

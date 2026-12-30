package source

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

type ImpactRepository struct {
	Root          string   `json:"-"`
	ProjectSHA256 string   `json:"project_sha256"`
	TargetSHA256  string   `json:"target_sha256"`
	Repo          string   `json:"repo"`
	Head          string   `json:"head"`
	Dirty         []string `json:"dirty_paths"`
}

func CaptureImpactRepository(ctx context.Context, project, requested string) (ImpactRepository, error) {
	value := ImpactRepository{Dirty: []string{}}
	if err := ctx.Err(); err != nil {
		return value, err
	}
	project, err := canonicalDirectory(project)
	if err != nil {
		return value, err
	}
	if requested == "" {
		requested = project
	} else if !filepath.IsAbs(requested) {
		requested = filepath.Join(project, requested)
	}
	requested, err = canonicalDirectory(requested)
	if err != nil {
		return value, err
	}
	raw, err := gitContext(ctx, requested, "rev-parse", "--show-toplevel")
	if err != nil {
		return value, err
	}
	value.Root, err = canonicalDirectory(strings.TrimSpace(string(raw)))
	if err != nil {
		return value, err
	}
	value.ProjectSHA256, value.TargetSHA256 = reviewHash([]byte(project)), reviewHash([]byte(value.Root))
	relative, err := filepath.Rel(project, value.Root)
	if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		value.Repo = filepath.ToSlash(relative)
	} else {
		value.Repo = "external:" + value.TargetSHA256[:16]
	}
	head, headErr := gitContext(ctx, value.Root, "rev-parse", "--verify", "HEAD")
	if headErr == nil {
		value.Head = strings.TrimSpace(string(head))
		if !objectID.MatchString(value.Head) {
			return value, errors.New("impact repository HEAD is invalid")
		}
	} else {
		if _, err := gitContext(ctx, value.Root, "symbolic-ref", "--quiet", "HEAD"); err != nil {
			return value, headErr
		}
		value.Head = "unavailable"
	}
	seen := map[string]bool{}
	for _, arguments := range [][]string{{"diff", "--name-only", "-z", "--no-renames"}, {"diff", "--cached", "--name-only", "-z", "--no-renames"}, {"ls-files", "--others", "--exclude-standard", "-z"}} {
		raw, err := gitContext(ctx, value.Root, arguments...)
		if err != nil {
			return value, err
		}
		for _, record := range bytes.Split(raw, []byte{0}) {
			if len(record) == 0 {
				continue
			}
			path := string(record)
			private, relErr := filepath.Rel(value.Root, filepath.Join(project, filepath.FromSlash(stateformat.Directory)))
			private = filepath.ToSlash(private)
			if relErr == nil && (path == private || strings.HasPrefix(path, private+"/")) {
				continue
			}
			if !CanonicalGitPath(path) || !seen[path] && len(seen) >= 10000 {
				return value, errors.New("impact dirty-path inventory is invalid or oversized")
			}
			seen[path] = true
		}
	}
	for path := range seen {
		value.Dirty = append(value.Dirty, path)
	}
	sort.Strings(value.Dirty)
	return value, ctx.Err()
}

// ImpactScope is an advisory subject, deliberately distinct from a claim
// snapshot: up to200 affected paths never become a whole-project proof.
type ImpactScope struct {
	Format        string                  `json:"format"`
	ProjectSHA256 string                  `json:"target_sha256"`
	Paths         []string                `json:"paths"`
	Entries       map[string]ContentEntry `json:"entries"`
	Fingerprint   string                  `json:"fingerprint"`
}

const ImpactScopeFormat = "tenetora-go-impact-scope-v1"

func (v ImpactScope) fingerprint() string {
	return reviewJSON(struct {
		Format, Target string
		Paths          []string
		Entries        map[string]ContentEntry
	}{v.Format, v.ProjectSHA256, v.Paths, v.Entries})
}
func (v ImpactScope) Validate() error {
	if v.Format != ImpactScopeFormat || !reviewDigest.MatchString(v.ProjectSHA256) || v.Paths == nil || len(v.Paths) > 200 || v.Entries == nil || len(v.Entries) > 1000 || v.Fingerprint != v.fingerprint() {
		return errors.New("impact scope snapshot is invalid")
	}
	last := ""
	for _, path := range v.Paths {
		if !contentPath(path) || path <= last {
			return errors.New("impact scope paths are not canonical and sorted")
		}
		last = path
	}
	for path, entry := range v.Entries {
		if !contentPath(path) || !contentSelected(path, v.Paths) || entry.Kind != "missing" && entry.Kind != "file" && entry.Kind != "symlink" && entry.Kind != "submodule" || entry.Kind == "missing" && (entry.Mode != 0 || entry.SHA256 != "") || entry.Kind != "missing" && (!reviewDigest.MatchString(entry.SHA256) || entry.Mode > 07777) {
			return errors.New("impact scope entry is invalid")
		}
	}
	if len(v.Paths) == 0 && len(v.Entries) != 0 {
		return errors.New("empty impact scope cannot claim project content")
	}
	return nil
}
func CaptureImpactScope(ctx context.Context, root string, paths []string) (ImpactScope, error) {
	value := ImpactScope{Format: ImpactScopeFormat, Paths: slices.Clone(paths), Entries: map[string]ContentEntry{}}
	if value.Paths == nil {
		value.Paths = []string{}
	}
	sort.Strings(value.Paths)
	value.Paths = slices.Compact(value.Paths)
	if len(value.Paths) > 200 {
		return value, errors.New("too many impact affected paths")
	}
	canonical, err := canonicalDirectory(root)
	if err != nil {
		return value, err
	}
	value.ProjectSHA256 = reviewHash([]byte(canonical))
	capture := func() (map[string]ContentEntry, error) {
		entries := map[string]ContentEntry{}
		for start := 0; start < len(value.Paths); start += 128 {
			end := start + 128
			if end > len(value.Paths) {
				end = len(value.Paths)
			}
			part, err := CaptureWorktreeContext(ctx, canonical, value.Paths[start:end], value.Paths[start:end])
			if err != nil {
				return nil, err
			}
			for path, entry := range part.Entries {
				entries[path] = entry
				if len(entries) > 1000 {
					return nil, errors.New("impact scope entry inventory exceeds limit")
				}
			}
		}
		return entries, ctx.Err()
	}
	value.Entries, err = capture()
	if err != nil {
		return value, err
	}
	final, err := capture()
	if err != nil || reviewJSON(final) != reviewJSON(value.Entries) {
		return value, errors.New("impact affected content changed while capturing")
	}
	value.Fingerprint = value.fingerprint()
	return value, value.Validate()
}

// ImpactStagedInputs reads the patch and Go sources from the same index. A
// candidate filter must accept every relevant line at any selected path.
func ImpactStagedInputs(ctx context.Context, subject GuardSubject, candidate func(string) bool) (map[string][]string, map[string]ImpactGoFile, error) {
	if subject.Operation != "commit" || subject.Root == "" {
		return nil, nil, errors.New("impact detection requires actual commit index subject")
	}
	lines, err := impactChangedLines(ctx, subject, candidate)
	if err != nil {
		return nil, nil, err
	}
	goFiles, err := impactGoFiles(ctx, subject)
	if err != nil {
		return nil, nil, err
	}
	final, err := CaptureGuardSubject(ctx, subject.Root, "", "commit")
	if err != nil || final.Review.Fingerprint != subject.Review.Fingerprint {
		return nil, nil, errors.New("staged impact subject changed during inspection")
	}
	return lines, goFiles, ctx.Err()
}

func impactChangedLines(ctx context.Context, subject GuardSubject, candidate func(string) bool) (map[string][]string, error) {
	result := map[string][]string{}
	total := 0
	args := []string{"diff", "--cached", "--no-ext-diff", "--no-textconv", "--text", "--unified=0", "--no-color", "--no-renames", "--"}
	count := func(raw []byte) error {
		total += len(raw)
		if total > maxGuardGitOutput {
			return errors.New("impact staged patch exceeds byte limit")
		}
		return nil
	}
	hasCandidate := func(raw []byte) bool {
		for line := range impactPatchLines(raw) {
			if candidate(line) {
				return true
			}
		}
		return false
	}
	scan := func(paths []string) error {
		if candidate != nil && len(paths) > 1 {
			raw, err := gitContext(ctx, subject.Root, append(args, paths...)...)
			if err == nil {
				if !hasCandidate(raw) {
					return count(raw)
				}
			} else if !errors.Is(err, errGitOutputLimit) {
				return err
			}
		}
		for _, path := range paths {
			raw, err := gitContext(ctx, subject.Root, append(args, path)...)
			if err != nil {
				return err
			}
			if err := count(raw); err != nil {
				return err
			}
			for line := range impactPatchLines(raw) {
				if candidate == nil || candidate(line) {
					result[path] = append(result[path], line)
				}
			}
		}
		return nil
	}
	useGroups := true
	if candidate != nil {
		whole, err := wholeGuardPatch(ctx, subject, true, args)
		if err != nil {
			return nil, err
		}
		if whole != nil && !hasCandidate(whole) {
			if err := count(whole); err != nil {
				return nil, err
			}
			useGroups = false
		}
	}
	if useGroups {
		if err := forGuardPatchGroup(subject, true, scan); err != nil {
			return nil, err
		}
	}
	return result, ctx.Err()
}

func impactPatchLines(raw []byte) func(func(string) bool) {
	return func(yield func(string) bool) {
		for line := range strings.SplitSeq(string(raw), "\n") {
			if len(line) == 0 || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
				continue
			}
			if (line[0] == '+' || line[0] == '-') && !yield(line[1:]) {
				return
			}
		}
	}
}

type ImpactHeadTransition struct {
	Recorded string            `json:"recorded_head"`
	Current  string            `json:"current_head"`
	Changed  bool              `json:"changed"`
	Reflog   map[string]string `json:"reflog"`
}

func ImpactTransition(ctx context.Context, root, recorded, current string) ImpactHeadTransition {
	value := ImpactHeadTransition{Recorded: recorded, Current: current, Changed: recorded != current, Reflog: map[string]string{"status": "unavailable"}}
	if raw, err := gitContext(ctx, root, "reflog", "-1", "--format=%H%x09%gD%x09%gs"); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		parts := strings.SplitN(strings.TrimSpace(string(raw)), "\t", 3)
		keys := []string{"head", "selector", "summary"}
		value.Reflog = map[string]string{"status": "available"}
		for i, text := range parts {
			if i >= len(keys) {
				break
			}
			safe := inputguard.RedactData(text)
			runes := []rune(safe)
			if len(runes) > 300 {
				safe = string(runes[:300])
			}
			value.Reflog[keys[i]] = safe
		}
	}
	return value
}

// ImpactGoFile holds the staged and prior blob bytes for a Go source path.
type ImpactGoFile struct{ Before, After []byte }

func impactGoFiles(ctx context.Context, subject GuardSubject) (map[string]ImpactGoFile, error) {
	result := map[string]ImpactGoFile{}
	type selection struct {
		path   string
		before bool
	}
	selected := map[string][]selection{}
	for _, path := range subject.Paths {
		if !strings.HasSuffix(strings.ToLower(path), ".go") {
			continue
		}
		for i, object := range []GuardObject{subject.PreviousObjects[path], subject.Objects[path]} {
			if object.Kind != "file" {
				continue
			}
			if !objectID.MatchString(object.OID) {
				return nil, errors.New("invalid Go impact object")
			}
			selected[object.OID] = append(selected[object.OID], selection{path, i == 0})
		}
		result[path] = ImpactGoFile{}
	}
	if len(result) == 0 {
		return result, ctx.Err()
	}
	ids := slices.Sorted(maps.Keys(selected))
	if _, err := readGitBlobStream(ctx, subject.Root, ids, maxGuardGitOutput, func(oid string) int {
		return len(selected[oid])
	}, func(oid string, raw []byte) {
		for _, file := range selected[oid] {
			value := result[file.path]
			// Keep each source independent of the stream buffer and other files.
			if file.before {
				value.Before = bytes.Clone(raw)
			} else {
				value.After = bytes.Clone(raw)
			}
			result[file.path] = value
		}
	}); err != nil {
		return nil, err
	}
	return result, ctx.Err()
}

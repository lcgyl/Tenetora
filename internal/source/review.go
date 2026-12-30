package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ReviewSubject identifies Git objects, not the possibly different worktree
// bytes. Index and committed tree subjects with the same parents/content have
// the same fingerprint. No checkout path or blob content enters the record.
type ReviewSubject struct {
	ProjectSHA256 string            `json:"project_sha256"`
	GitPath       string            `json:"git_path"`
	Kind          string            `json:"kind"`
	Fingerprint   string            `json:"fingerprint"`
	Parents       []string          `json:"parents"`
	Entries       map[string]string `json:"entries"`
	ScopeBound    bool              `json:"scope_bound"`
	Scope         []string          `json:"scope"`
	ScopeSHA256   string            `json:"scope_sha256"`
}

var objectID = lazypattern.New(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
var reviewDigest = lazypattern.New(`^[0-9a-f]{64}$`)

func reviewHash(raw []byte) string { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }
func reviewJSON(value any) string  { raw, _ := json.Marshal(value); return reviewHash(raw) }

func reviewPath(path string) bool {
	if path == "" || !utf8.ValidString(path) || filepath.IsAbs(path) || strings.ContainsAny(path, "\\:") || strings.IndexByte(path, 0) >= 0 || len(path) > 4096 {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// CanonicalGitPath validates an already captured Git name. Unlike user scope
// input it does not trim whitespace or interpret a leading ~/ as home syntax.
func CanonicalGitPath(path string) bool { return reviewPath(path) }

func normalizeScope(scopes []string) ([]string, error) {
	seen := map[string]bool{}
	for _, scope := range scopes {
		scope = strings.TrimSpace(strings.ReplaceAll(scope, "\\", "/"))
		if scope == "" || scope == "." {
			continue
		}
		if !reviewPath(scope) || strings.IndexFunc(scope, unicode.IsControl) >= 0 || len(seen) >= 128 {
			return nil, errors.New("review scope must be a bounded Git-relative path")
		}
		seen[scope] = true
	}
	result := []string{}
	for scope := range seen {
		result = append(result, scope)
	}
	sort.Strings(result)
	return result, nil
}

func reviewScopeHash(scopes []string, entries map[string]string) string {
	selected := map[string]string{}
	for path, digest := range entries {
		match := len(scopes) == 0
		for _, scope := range scopes {
			match = match || path == scope || strings.HasPrefix(path, scope+"/")
		}
		if match {
			selected[path] = digest
		}
	}
	return reviewJSON(struct {
		Scope   []string          `json:"scope"`
		Entries map[string]string `json:"entries"`
	}{scopes, selected})
}

func (value ReviewSubject) subjectHash() string {
	return reviewJSON(struct {
		Format  string            `json:"format"`
		Project string            `json:"project"`
		GitPath string            `json:"git_path"`
		Parents []string          `json:"parents"`
		Entries map[string]string `json:"entries"`
	}{"tenetora-go-git-review-v1", value.ProjectSHA256, value.GitPath, value.Parents, value.Entries})
}

func (value ReviewSubject) Validate() error {
	if value.Kind == "unbound" {
		if !reviewDigest.MatchString(value.ProjectSHA256) || value.GitPath != "" || value.Fingerprint != "" || value.ScopeSHA256 != "" || value.ScopeBound || value.Parents == nil || len(value.Parents) != 0 || value.Entries == nil || len(value.Entries) != 0 || value.Scope == nil || len(value.Scope) != 0 {
			return errors.New("unbound local review must not claim a Git subject or scope")
		}
		return nil
	}
	if !reviewDigest.MatchString(value.ProjectSHA256) || (value.GitPath != "." && !reviewPath(value.GitPath)) || (value.Kind != "index" && value.Kind != "head") || value.Entries == nil || len(value.Entries) > 20000 || value.Parents == nil || len(value.Parents) > 128 || value.Scope == nil {
		return errors.New("invalid Git review subject shape")
	}
	for _, parent := range value.Parents {
		if !objectID.MatchString(parent) {
			return errors.New("invalid review parent identity")
		}
	}
	for path, digest := range value.Entries {
		if !reviewPath(path) || !reviewDigest.MatchString(digest) {
			return errors.New("invalid review entry")
		}
	}
	scope, err := normalizeScope(value.Scope)
	if err != nil || !bytes.Equal(mustMarshal(scope), mustMarshal(value.Scope)) || (!value.ScopeBound && len(value.Scope) != 0) || value.ScopeSHA256 != reviewScopeHash(value.Scope, value.Entries) || value.Fingerprint != value.subjectHash() {
		return errors.New("Git review subject/scope integrity mismatch")
	}
	return nil
}

func mustMarshal(value any) []byte { raw, _ := json.Marshal(value); return raw }

// Local review is eligible only without visible Git metadata, independently
// of whether the Git executable is available. Broken repositories never
// silently become unbound reviews.
func CaptureUnbound(project string) (ReviewSubject, error) {
	canonical, err := filepath.Abs(project)
	if err != nil {
		return ReviewSubject{}, err
	}
	canonical, err = filepath.EvalSymlinks(canonical)
	if err != nil {
		return ReviewSubject{}, err
	}
	current := canonical
	for depth := 0; depth < 128; depth++ {
		if _, err := os.Lstat(filepath.Join(current, ".git")); err == nil {
			return ReviewSubject{}, errors.New("Git metadata forbids unbound local review")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return ReviewSubject{}, err
		}
		bare := true
		for _, name := range []string{"HEAD", "objects", "refs"} {
			if _, err := os.Lstat(filepath.Join(current, name)); errors.Is(err, fs.ErrNotExist) {
				bare = false
			} else if err != nil {
				return ReviewSubject{}, err
			}
		}
		if bare {
			return ReviewSubject{}, errors.New("bare repository metadata forbids unbound local review")
		}
		parent := filepath.Dir(current)
		if parent == current {
			value := ReviewSubject{ProjectSHA256: reviewHash([]byte(canonical)), Kind: "unbound", Parents: []string{}, Entries: map[string]string{}, Scope: []string{}}
			return value, value.Validate()
		}
		current = parent
	}
	return ReviewSubject{}, errors.New("project ancestry exceeds bounded local review inspection")
}

func SelectReview(project, gitPath, requested, trigger string, scopes []string) (ReviewSubject, error) {
	if requested == "" {
		requested = "auto"
	}
	if requested != "auto" && requested != "index" && requested != "head" {
		return ReviewSubject{}, errors.New("review subject selection must be auto, index or head")
	}
	push := strings.EqualFold(strings.TrimSpace(trigger), "push")
	if requested == "auto" && !push && gitPath == "" && scopes == nil {
		if value, err := CaptureUnbound(project); err == nil {
			return value, nil
		}
	}
	kind := requested
	if kind == "auto" {
		kind = "index"
		if push {
			kind = "head"
		}
	}
	return CaptureReview(project, gitPath, kind, scopes)
}

func reviewParents(root, kind string) ([]string, error) {
	return reviewParentsContext(context.Background(), root, kind)
}

func reviewParentsContext(ctx context.Context, root, kind string) ([]string, error) {
	if kind == "head" {
		raw, err := gitContext(ctx, root, "show", "-s", "--format=%P", "HEAD")
		if err != nil {
			return nil, err
		}
		return append([]string{}, strings.Fields(string(raw))...), nil
	}
	parents := []string{}
	var path string
	raw, err := gitContext(ctx, root, "rev-parse", "--path-format=absolute", "--verify", "--git-path", "MERGE_HEAD", "HEAD")
	if err == nil {
		locator, head, ok := strings.Cut(strings.TrimSuffix(string(raw), "\n"), "\n")
		if ok && filepath.IsAbs(locator) && objectID.MatchString(head) {
			path = locator
			parents = append(parents, head)
		}
	}
	if path == "" {
		head, err := gitContext(ctx, root, "rev-parse", "--verify", "HEAD")
		if err == nil {
			parents = append(parents, strings.TrimSpace(string(head)))
		} else {
			// Only a missing symbolic branch is accepted as an unborn index.
			ref, refErr := gitContext(ctx, root, "symbolic-ref", "-q", "HEAD")
			refs, listErr := gitContext(ctx, root, "for-each-ref", "--format=%(refname)")
			if refErr != nil || listErr != nil || bytes.Contains(refs, bytes.TrimSpace(ref)) {
				return nil, errors.New("review HEAD cannot be resolved")
			}
		}
		mergePath, err := gitContext(ctx, root, "rev-parse", "--git-path", "MERGE_HEAD")
		if err != nil {
			return nil, err
		}
		path = strings.TrimSpace(string(mergePath))
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
	}
	return appendMergeParents(path, parents)
}

func appendMergeParents(path string, parents []string) ([]string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return parents, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16*1024 {
		return nil, errors.New("review merge parents are unsafe or unreadable")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	parents = append(parents, strings.Fields(string(raw))...)
	return parents, nil
}

func captureReviewOnce(project, relative, kind string, scopes []string) (ReviewSubject, error) {
	root := filepath.Join(project, filepath.FromSlash(relative))
	var raw []byte
	var err error
	if kind == "index" {
		raw, err = git(root, "ls-files", "--stage", "-z")
	} else {
		raw, err = git(root, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
	}
	if err != nil {
		return ReviewSubject{}, err
	}
	value := ReviewSubject{ProjectSHA256: reviewHash([]byte(project)), GitPath: relative, Kind: kind, Entries: map[string]string{}, ScopeBound: scopes != nil}
	value.Scope, err = normalizeScope(scopes)
	if err != nil {
		return ReviewSubject{}, err
	}
	value.Parents, err = reviewParents(root, kind)
	if err != nil {
		return ReviewSubject{}, err
	}
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		header, path, ok := strings.Cut(string(record), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || !reviewPath(path) || len(value.Entries) >= 20000 {
			return ReviewSubject{}, errors.New("invalid or oversized Git review inventory")
		}
		mode, oid := fields[0], fields[1]
		if kind == "index" && fields[2] != "0" {
			return ReviewSubject{}, errors.New("unmerged index cannot be reviewed as a candidate")
		}
		if kind == "head" {
			oid = fields[2]
		}
		if !objectID.MatchString(oid) || !strings.Contains("|100644|100755|120000|160000|", "|"+mode+"|") {
			return ReviewSubject{}, errors.New("unsupported Git object in review")
		}
		if _, exists := value.Entries[path]; exists {
			return ReviewSubject{}, errors.New("duplicate Git review path")
		}
		value.Entries[path] = reviewHash([]byte(mode + " " + oid + "\t" + path + "\x00"))
	}
	value.ScopeSHA256 = reviewScopeHash(value.Scope, value.Entries)
	value.Fingerprint = value.subjectHash()
	return value, value.Validate()
}

// CaptureReview checks two complete observations so a changing index/HEAD is
// not silently bound to a mixed snapshot. Git inherits no outer Hook index.
func CaptureReview(project, rawGitPath, kind string, scopes []string) (ReviewSubject, error) {
	if kind != "index" && kind != "head" {
		return ReviewSubject{}, errors.New("review subject must select index or head")
	}
	project, err := filepath.Abs(project)
	if err != nil {
		return ReviewSubject{}, err
	}
	project, err = filepath.EvalSymlinks(project)
	if err != nil {
		return ReviewSubject{}, err
	}
	if rawGitPath == "" {
		rawGitPath = "."
	}
	if filepath.IsAbs(rawGitPath) {
		return ReviewSubject{}, errors.New("review Git path must be project-relative")
	}
	candidate, err := filepath.EvalSymlinks(filepath.Join(project, rawGitPath))
	if err != nil {
		return ReviewSubject{}, err
	}
	inside := func(path string) bool {
		rel, err := filepath.Rel(project, path)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if !inside(candidate) {
		return ReviewSubject{}, errors.New("review Git path escapes project")
	}
	top, err := git(candidate, "rev-parse", "--show-toplevel")
	if err != nil {
		return ReviewSubject{}, err
	}
	root, err := filepath.EvalSymlinks(strings.TrimSpace(string(top)))
	if err != nil || !inside(root) {
		return ReviewSubject{}, errors.New("review repository escapes governed project")
	}
	relative, err := filepath.Rel(project, root)
	if err != nil {
		return ReviewSubject{}, err
	}
	relative = filepath.ToSlash(relative)
	first, err := captureReviewOnce(project, relative, kind, scopes)
	if err != nil {
		return ReviewSubject{}, err
	}
	second, err := captureReviewOnce(project, relative, kind, scopes)
	if err != nil {
		return ReviewSubject{}, err
	}
	if first.Fingerprint != second.Fingerprint {
		return ReviewSubject{}, errors.New("review Git subject changed during capture")
	}
	return second, nil
}

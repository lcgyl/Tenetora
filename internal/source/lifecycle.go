package source

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// LifecycleFiles is a read-only filename inventory for init/extraction. An
// index gitlink and a worktree declaration remain distinct provenance facts.
type LifecycleFiles struct {
	Git                     bool
	Paths, Gitlinks, Nested []string
}

func CaptureLifecycleFiles(ctx context.Context, root string) (LifecycleFiles, error) {
	value := LifecycleFiles{Paths: []string{}, Gitlinks: []string{}, Nested: []string{}}
	store, err := safeio.Open(root)
	if err != nil {
		return value, err
	}
	defer store.Close()
	if _, err := gitContext(ctx, root, "rev-parse", "--show-toplevel"); err != nil {
		if _, markErr := store.EntryKind(".git"); !errors.Is(markErr, fs.ErrNotExist) {
			return value, errors.New("declared Git root cannot be inventoried safely")
		}
		return value, ctx.Err()
	}
	value.Git = true
	raw, err := gitContext(ctx, root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return value, err
	}
	objects, _, err := indexRepositoryObjects(ctx, root)
	if err != nil {
		return value, err
	}
	for path, object := range objects {
		if object.Kind == "submodule" {
			value.Gitlinks = append(value.Gitlinks, path)
		}
	}
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		name := string(record)
		if strings.HasSuffix(name, "/") {
			clean := strings.TrimSuffix(name, "/")
			if !CanonicalGitPath(clean) {
				return value, errors.New("invalid nested repository filename")
			}
			value.Nested = append(value.Nested, clean)
			continue
		}
		if !CanonicalGitPath(name) {
			return value, errors.New("invalid project inventory filename")
		}
		if !slices.Contains(value.Gitlinks, name) {
			value.Paths = append(value.Paths, name)
		}
		if len(value.Paths) > 10000 {
			return value, errors.New("project inventory exceeds file bound")
		}
	}
	for _, items := range []*[]string{&value.Paths, &value.Gitlinks, &value.Nested} {
		slices.Sort(*items)
		*items = slices.Compact(*items)
	}
	return value, ctx.Err()
}

// ParseLifecycleSubmodules delegates Git config syntax to Git with a captured
// stdin file. Includes are disabled; mutable disk paths are never reread by Git.
func ParseLifecycleSubmodules(ctx context.Context, root string, raw []byte) ([]string, error) {
	result := []string{}
	if len(raw) == 0 {
		return result, nil
	}
	if len(raw) > 1024*1024 || !utf8.Valid(raw) {
		return nil, errors.New("invalid or oversized worktree submodule declaration")
	}
	output, err := gitInputContext(ctx, root, raw, "config", "--no-includes", "--null", "--file", "-", "--list")
	if err != nil {
		return nil, err
	}
	for _, record := range bytes.Split(output, []byte{0}) {
		key, value, ok := strings.Cut(string(record), "\n")
		if !ok || !strings.HasPrefix(key, "submodule.") || !strings.HasSuffix(key, ".path") {
			continue
		}
		clean := strings.ReplaceAll(strings.TrimSpace(value), "\\", "/")
		if !CanonicalGitPath(clean) {
			return nil, errors.New("submodule declaration contains unsafe path")
		}
		result = append(result, clean)
		if len(result) > 128 {
			return nil, errors.New("too many declared submodule paths")
		}
	}
	slices.Sort(result)
	return slices.Compact(result), ctx.Err()
}

// LifecycleGitlinks inventories boundary metadata without imposing the source
// file-count budget on an explicitly selected scaffold-only initialization.
func LifecycleGitlinks(ctx context.Context, root string) ([]string, error) {
	result := []string{}
	raw, err := gitContext(ctx, root, "ls-files", "--stage", "-z")
	if err != nil {
		store, openErr := safeio.Open(root)
		if openErr != nil {
			return nil, openErr
		}
		defer store.Close()
		if _, markErr := store.EntryKind(".git"); errors.Is(markErr, fs.ErrNotExist) {
			return result, ctx.Err()
		}
		return nil, err
	}
	for _, record := range bytes.Split(raw, []byte{0}) {
		header, name, ok := strings.Cut(string(record), "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(header)
		if len(fields) != 3 {
			return nil, errors.New("invalid lifecycle index record")
		}
		if fields[0] != "160000" {
			continue
		}
		if fields[2] != "0" || !CanonicalGitPath(name) {
			return nil, errors.New("unsafe or conflicted lifecycle submodule boundary")
		}
		result = append(result, name)
		if len(result) > 128 {
			return nil, errors.New("too many lifecycle submodule boundaries")
		}
	}
	slices.Sort(result)
	return slices.Compact(result), ctx.Err()
}

// VerifyLifecyclePrivateStorage checks effective Git rules and index exposure
// before a native initializer persists private rollback backups. It never
// changes the index, runs filters, or adopts an ignore line as proof by itself.
func VerifyLifecyclePrivateStorage(ctx context.Context, root, relative string) error {
	store, err := safeio.Open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	if _, err := gitContext(ctx, root, "rev-parse", "--show-toplevel"); err != nil {
		if _, markErr := store.EntryKind(".git"); errors.Is(markErr, fs.ErrNotExist) {
			return ctx.Err()
		}
		return lifecyclePrivacyError(err, "Git privacy state cannot be checked")
	}
	if !CanonicalGitPath(relative) {
		return errors.New("invalid private storage path")
	}
	tracked, err := gitContext(ctx, root, "ls-files", "-z", "--", relative+"/")
	if err != nil || len(tracked) > 0 {
		return lifecyclePrivacyError(err, "private native state is tracked or index privacy cannot be checked; preserve data and explicitly repair the index first")
	}
	probe := relative + "/__tenetora_native_private_probe__"
	raw, err := gitInputContext(ctx, root, []byte(probe+"\x00"), "check-ignore", "--no-index", "--stdin", "-z", "--verbose")
	if err != nil {
		return lifecyclePrivacyError(err, "native private state is not effectively ignored; resolve deeper ignore overrides before initialization")
	}
	fields := bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0})
	if len(fields) != 4 || string(fields[3]) != probe || len(fields[2]) == 0 || fields[2][0] == '!' {
		return errors.New("native private storage ignore rule is ineffective")
	}
	return ctx.Err()
}

// VerifyLifecyclePrivateFiles checks exact private artifacts, including files
// below otherwise public context directories. Unlike the directory probe it
// also rejects an already tracked exact filename. It never changes the index.
func VerifyLifecyclePrivateFiles(ctx context.Context, root string, paths []string) error {
	if len(paths) == 0 || len(paths) > 1024 {
		return errors.New("invalid private file selection")
	}
	store, err := safeio.Open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	if _, err := gitContext(ctx, root, "rev-parse", "--show-toplevel"); err != nil {
		if _, markErr := store.EntryKind(".git"); errors.Is(markErr, fs.ErrNotExist) {
			return ctx.Err()
		}
		return lifecyclePrivacyError(err, "Git privacy state cannot be checked")
	}
	for _, relative := range paths {
		if !CanonicalGitPath(relative) {
			return errors.New("invalid private file path")
		}
	}
	args := append([]string{"ls-files", "-z", "--"}, paths...)
	tracked, err := gitContext(ctx, root, args...)
	if err != nil || len(tracked) > 0 {
		return lifecyclePrivacyError(err, "private native artifact is tracked or index privacy cannot be checked")
	}
	input := []byte(strings.Join(paths, "\x00") + "\x00")
	raw, err := gitInputContext(ctx, root, input, "check-ignore", "--no-index", "--stdin", "-z", "--verbose")
	if err != nil {
		return lifecyclePrivacyError(err, "private native artifact is not effectively ignored")
	}
	fields := bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0})
	if len(fields) != len(paths)*4 {
		return errors.New("private native artifact ignore coverage is incomplete")
	}
	for n, relative := range paths {
		if string(fields[n*4+3]) != relative || len(fields[n*4+2]) == 0 || fields[n*4+2][0] == '!' {
			return errors.New("private native artifact ignore rule is ineffective")
		}
	}
	return ctx.Err()
}

func lifecyclePrivacyError(cause error, diagnostic string) error {
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}
	return errors.New(diagnostic)
}

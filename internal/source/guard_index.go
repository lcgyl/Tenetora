package source

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/lazypattern"
)

var guardIndexLeaf = lazypattern.New(`^(index|index\.lock|next-index-[0-9]+\.lock)$`)
var errGuardIndex = errors.New("selected Git index is unavailable, unsafe or changed")

type guardIndexDirectory struct {
	path string
	file *os.File
	info fs.FileInfo
}

// GuardIndexSelection is a live, explicitly selected Git-owned index. Its
// private handle and byte fence never serialize as evidence or authority.
// The caller retains it through Run, Observe and final output, then closes it.
type GuardIndexSelection struct {
	mu                                    sync.RWMutex
	project, target, common, gitdir, name string
	directories                           []guardIndexDirectory
	directory                             *os.Root
	file                                  *os.File
	pathPins                              []*os.File
	checkNative                           func() error
	info                                  fs.FileInfo
	stamp, digest                         string
	closed                                bool
}

type guardIndexContextKey struct{}

func guardIndexContext(ctx context.Context) *GuardIndexSelection {
	value, _ := ctx.Value(guardIndexContextKey{}).(*GuardIndexSelection)
	return value
}

func withoutGuardIndex(ctx context.Context) context.Context {
	return context.WithValue(ctx, guardIndexContextKey{}, (*GuardIndexSelection)(nil))
}

// WithGuardIndex carries a verified selection to the one source Git runner.
// It never reads an ambient Git selector or makes a string into authority.
func WithGuardIndex(ctx context.Context, selected *GuardIndexSelection) (context.Context, error) {
	if selected == nil {
		return ctx, nil
	}
	if current := guardIndexContext(ctx); current != nil && current != selected {
		return nil, errGuardIndex
	}
	if err := selected.Validate(ctx); err != nil {
		return nil, err
	}
	return context.WithValue(ctx, guardIndexContextKey{}, selected), nil
}

func guardGitDirectory(ctx context.Context, target string) (string, error) {
	raw, err := gitContext(withoutGuardIndex(ctx), target, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", errGuardIndex
	}
	return canonicalDirectory(strings.TrimSpace(string(raw)))
}

// OpenGuardIndex accepts only the actual selected worktree's direct Git-owned
// index/index.lock/next-index-PID.lock. It never creates or copies an index.
func OpenGuardIndex(ctx context.Context, project, requested, indexFile string) (*GuardIndexSelection, error) {
	if !guardIndexSupported {
		return nil, errors.New("explicit Git index selection is not implemented on this platform")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	project, target, common, err := guardRoots(withoutGuardIndex(ctx), project, requested)
	if err != nil {
		return nil, errGuardIndex
	}
	gitdir, err := guardGitDirectory(ctx, target)
	if err != nil {
		return nil, errGuardIndex
	}
	if indexFile == "" || !fs.ValidPath(filepath.ToSlash(filepath.Base(indexFile))) || strings.IndexByte(indexFile, 0) >= 0 {
		return nil, errGuardIndex
	}
	for _, part := range strings.Split(filepath.ToSlash(indexFile), "/") {
		if part == ".." {
			return nil, errGuardIndex
		}
	}
	path := indexFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(target, path)
	}
	path = filepath.Clean(path)
	parent, parentErr := canonicalDirectory(filepath.Dir(path))
	parentInfo, parentInfoErr := os.Lstat(filepath.Dir(path))
	if parentErr != nil || parent != gitdir || parentInfoErr != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || !guardIndexLeaf.MatchString(filepath.Base(path)) {
		return nil, errGuardIndex
	}
	value := &GuardIndexSelection{project: project, target: target, common: common, gitdir: gitdir, name: filepath.Base(path)}
	fail := func() (*GuardIndexSelection, error) { value.Close(); return nil, errGuardIndex }
	for _, name := range []string{project, target, common, gitdir} {
		info, err := os.Lstat(name)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fail()
		}
		file, err := os.Open(name)
		if err != nil {
			return fail()
		}
		opened, err := file.Stat()
		if err != nil || !os.SameFile(info, opened) {
			file.Close()
			return fail()
		}
		value.directories = append(value.directories, guardIndexDirectory{name, file, opened})
	}
	value.directory, err = os.OpenRoot(gitdir)
	if err != nil {
		return fail()
	}
	before, err := value.directory.Lstat(value.name)
	if err != nil {
		return fail()
	}
	if _, err = guardIndexFileStamp(before); err != nil {
		return fail()
	}
	value.file, err = openGuardIndexFile(ctx, value)
	if err != nil {
		return fail()
	}
	value.info, err = value.file.Stat()
	if err != nil || !os.SameFile(before, value.info) {
		return fail()
	}
	value.stamp, err = guardIndexFileStamp(value.info)
	if err != nil {
		return fail()
	}
	raw, err := value.readBytes(ctx)
	if err != nil {
		return fail()
	}
	value.digest = reviewHash(raw)
	if err = value.Validate(ctx); err != nil {
		value.Close()
		return nil, err
	}
	// Parsing is performed by the same bounded readonly Git runner used for
	// subsequent capture. Truncated/unsupported indexes cannot become empty.
	selectedCtx := context.WithValue(ctx, guardIndexContextKey{}, value)
	if _, _, err = guardInventory(selectedCtx, target, "index"); err != nil {
		return fail()
	}
	if err = value.Validate(ctx); err != nil {
		value.Close()
		return nil, err
	}
	return value, nil
}

func (value *GuardIndexSelection) Close() error {
	if value == nil {
		return nil
	}
	value.mu.Lock()
	defer value.mu.Unlock()
	if value.closed {
		return nil
	}
	value.closed = true
	var err error
	if value.file != nil {
		err = errors.Join(err, value.file.Close())
	}
	if value.directory != nil {
		err = errors.Join(err, value.directory.Close())
	}
	for i := len(value.pathPins) - 1; i >= 0; i-- {
		err = errors.Join(err, value.pathPins[i].Close())
	}
	for _, directory := range value.directories {
		err = errors.Join(err, directory.file.Close())
	}
	return err
}

func (value *GuardIndexSelection) readBytes(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.NewSectionReader(value.file, 0, maxGuardBytes+1))
	if err != nil || len(raw) > maxGuardBytes {
		return nil, errGuardIndex
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return raw, nil
}

func (value *GuardIndexSelection) validateLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if value.closed || value.file == nil || value.directory == nil {
		return errGuardIndex
	}
	if value.checkNative != nil {
		if err := value.checkNative(); err != nil {
			return errGuardIndex
		}
	}
	for _, directory := range value.directories {
		named, err := os.Lstat(directory.path)
		if err != nil || !named.IsDir() || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(directory.info, named) {
			return errGuardIndex
		}
		opened, err := directory.file.Stat()
		if err != nil || !os.SameFile(directory.info, opened) {
			return errGuardIndex
		}
	}
	named, err := value.directory.Lstat(value.name)
	if err != nil || !os.SameFile(value.info, named) {
		return errGuardIndex
	}
	stamp, err := guardIndexFileStamp(named)
	if err != nil || stamp != value.stamp {
		return errGuardIndex
	}
	opened, err := value.file.Stat()
	if err != nil || !os.SameFile(value.info, opened) {
		return errGuardIndex
	}
	stamp, err = guardIndexFileStamp(opened)
	if err != nil || stamp != value.stamp {
		return errGuardIndex
	}
	raw, err := value.readBytes(ctx)
	if err != nil {
		return err
	}
	if reviewHash(raw) != value.digest {
		return errGuardIndex
	}
	after, err := value.file.Stat()
	if err != nil {
		return errGuardIndex
	}
	stamp, err = guardIndexFileStamp(after)
	if err != nil || stamp != value.stamp {
		return errGuardIndex
	}
	if value.checkNative != nil {
		if err := value.checkNative(); err != nil {
			return errGuardIndex
		}
	}
	return ctx.Err()
}

func (value *GuardIndexSelection) Validate(ctx context.Context) error {
	if value == nil {
		return errGuardIndex
	}
	value.mu.RLock()
	defer value.mu.RUnlock()
	if err := value.validateLocked(ctx); err != nil {
		return err
	}
	project, target, common, err := guardRoots(withoutGuardIndex(ctx), value.project, value.target)
	if err != nil || project != value.project || target != value.target || common != value.common {
		return errGuardIndex
	}
	gitdir, err := guardGitDirectory(ctx, target)
	if err != nil || gitdir != value.gitdir {
		return errGuardIndex
	}
	return value.validateLocked(ctx)
}

// prepareGuardIndexCommand is the sole selected-index injection point. Other
// physical repositories keep the ordinary sanitized environment; they never
// receive a parent worktree's index. The parent selection is still fenced.
func prepareGuardIndexCommand(ctx context.Context, root string, command *exec.Cmd, args []string) (func() error, error) {
	value := guardIndexContext(ctx)
	if value == nil {
		return func() error { return nil }, nil
	}
	value.mu.RLock()
	release := func() error { err := value.validateLocked(ctx); value.mu.RUnlock(); return err }
	if err := value.validateLocked(ctx); err != nil {
		value.mu.RUnlock()
		return nil, err
	}
	physical, err := canonicalDirectory(root)
	if err != nil {
		value.mu.RUnlock()
		return nil, errGuardIndex
	}
	if physical != value.target {
		within := func(parent string) bool {
			relative, err := filepath.Rel(parent, physical)
			return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
		}
		if physical != value.project && !within(value.target) && !within(value.project) {
			value.mu.RUnlock()
			return nil, errors.New("selected Git index cannot be applied to an unrelated repository")
		}
		return release, nil
	}
	if len(args) == 0 || !guardReadonlyCommand(args) {
		value.mu.RUnlock()
		return nil, errors.New("selected Git index only supports readonly inventory")
	}
	if err := guardIndexAttach(command, value); err != nil {
		value.mu.RUnlock()
		return nil, err
	}
	return release, nil
}

func guardReadonlyCommand(args []string) bool {
	switch args[0] {
	case "rev-parse", "rev-list", "for-each-ref", "show", "ls-files", "ls-tree", "diff", "diff-tree", "cat-file", "status", "check-ignore", "merge-base", "check-attr":
		return true
	case "config":
		for _, argument := range args[1:] {
			if argument == "--get" || argument == "--get-all" || argument == "--get-regexp" || argument == "--list" {
				return true
			}
		}
	case "symbolic-ref":
		return len(args) == 3 && (args[1] == "-q" || args[1] == "--quiet") && args[2] == "HEAD"
	case "reflog":
		return len(args) > 1 && strings.HasPrefix(args[1], "-")
	}
	return false
}

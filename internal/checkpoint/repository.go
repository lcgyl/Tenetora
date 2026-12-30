package checkpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

const maxGitOutput = 16 << 20

type repository struct {
	store  *safeio.Store
	git    string
	top    string
	common string
}

type gitOutput struct {
	bytes.Buffer
	overflow bool
}

func (b *gitOutput) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > maxGitOutput || b.overflow {
		b.overflow = true
		return len(raw), nil
	}
	return b.Buffer.Write(raw)
}

func (r *repository) command(ctx context.Context, directory string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// A local Git ref or worktree operation must not invoke project hooks,
	// resolve replacement objects, refresh the caller's index, or lazy-fetch.
	options := []string{"--no-replace-objects", "--no-optional-locks", "-C", directory,
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + r.git}
	cmd := exec.CommandContext(ctx, r.git, append(options, args...)...)
	cmd.Env = source.OfflineGitEnv(source.RepositoryEnv())
	cmd.WaitDelay = 250 * time.Millisecond
	var output gitOutput
	cmd.Stdout = &output
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if output.overflow {
		return nil, errors.New("Git output exceeds the project checkpoint limit")
	}
	return output.Bytes(), err
}

func (r *repository) query(ctx context.Context, args ...string) ([]byte, error) {
	out, err := r.command(ctx, r.store.Path(), args...)
	if err != nil {
		return nil, fmt.Errorf("Git %s query failed: %w", args[0], err)
	}
	return out, nil
}

func gitLine(raw []byte) string {
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
}

func samePath(left, right string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func inside(root, path string) bool {
	if samePath(root, path) {
		return true
	}
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// unredirectedPath allows missing leaf components but never follows a user
// alias. Darwin's standard /private aliases are canonicalized explicitly.
func unredirectedPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("invalid project or worktree path")
	}
	if runtime.GOOS == "darwin" {
		for _, alias := range []string{"/var", "/tmp", "/etc"} {
			if inside(alias, absolute) {
				if resolved, err := filepath.EvalSymlinks(alias); err == nil && resolved == "/private"+alias {
					absolute = "/private" + absolute
				}
				break
			}
		}
	}
	for parent := absolute; ; parent = filepath.Dir(parent) {
		canonical, err := filepath.EvalSymlinks(parent)
		if err == nil {
			if !samePath(canonical, parent) {
				return "", errors.New("project or worktree path contains a symbolic link or junction")
			}
			return absolute, nil
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(parent) == parent {
			return "", errors.New("project or worktree path cannot be resolved")
		}
		// A dangling link is a redirected entry, not a missing directory.
		if _, err := os.Lstat(parent); !errors.Is(err, fs.ErrNotExist) {
			return "", errors.New("project or worktree path contains an unsafe entry")
		}
	}
}

func openRepository(ctx context.Context, root string) (*repository, error) {
	path, err := unredirectedPath(root)
	if err != nil {
		return nil, err
	}
	store, err := safeio.Open(path)
	if err != nil {
		return nil, errors.New("checkpoint project is unavailable")
	}
	fail := func(err error) (*repository, error) {
		return nil, errors.Join(err, store.Close())
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		return fail(errors.New("Tenetora harness is missing or unsafe; initialize the project first"))
	}
	git, err := exec.LookPath("git")
	if err != nil {
		return fail(errors.New("Git is required for project checkpoints"))
	}
	git, err = filepath.Abs(git)
	if err != nil {
		return fail(err)
	}
	r := &repository{store: store, git: git}
	top, err := r.query(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return fail(errors.New("clean-git-ref requires a Git worktree"))
	}
	r.top, err = filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(gitLine(top))))
	if err != nil || !inside(r.top, path) {
		return fail(errors.New("checkpoint project is outside the selected Git worktree"))
	}
	common, err := r.query(ctx, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return fail(err)
	}
	r.common, err = filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(gitLine(common))))
	if err != nil {
		return fail(errors.New("Git repository identity is unavailable"))
	}
	if err := r.checkRoot(); err != nil {
		return fail(err)
	}
	return r, nil
}

func (r *repository) checkRoot() error {
	selected, err := r.store.RootInfo()
	if err != nil {
		return err
	}
	live, err := os.Lstat(r.store.Path())
	if err != nil || !os.SameFile(selected, live) {
		return errors.New("checkpoint project changed during the operation")
	}
	_, err = unredirectedPath(r.store.Path())
	return err
}

func (r *repository) head(ctx context.Context) (string, error) {
	raw, err := r.query(ctx, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil || !oidPattern.MatchString(gitLine(raw)) {
		return "", errors.New("Git HEAD is unavailable")
	}
	return gitLine(raw), nil
}

func (r *repository) status(ctx context.Context, directory string) ([]byte, error) {
	return r.command(ctx, directory, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none")
}

type gitState struct {
	Head   string
	Digest string
	Clean  bool
}

func (r *repository) snapshot(ctx context.Context) (gitState, error) {
	head, err := r.head(ctx)
	if err != nil {
		return gitState{}, err
	}
	raw, err := r.status(ctx, r.store.Path())
	if err != nil {
		return gitState{}, errors.New("Git worktree status is unavailable")
	}
	current, err := r.head(ctx)
	if err != nil || head != current {
		return gitState{}, errors.New("Git HEAD changed while reading worktree status")
	}
	if err := r.checkRoot(); err != nil {
		return gitState{}, err
	}
	return gitState{Head: head, Digest: digest(raw), Clean: len(raw) == 0}, nil
}

func (r *repository) refMatches(ctx context.Context, id, oid string) bool {
	// A checkpoint ref is direct. Its commit must still be available locally.
	raw, err := r.query(ctx, "rev-parse", "--verify", refPrefix+id)
	if err != nil || gitLine(raw) != oid {
		return false
	}
	if _, err := r.command(ctx, r.store.Path(), "symbolic-ref", "--quiet", refPrefix+id); !isExitOne(err) {
		return false
	}
	raw, err = r.query(ctx, "cat-file", "-t", oid)
	return err == nil && gitLine(raw) == "commit"
}

func isExitOne(err error) bool {
	var failure *exec.ExitError
	return errors.As(err, &failure) && failure.ExitCode() == 1
}

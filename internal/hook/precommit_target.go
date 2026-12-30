package hook

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

type precommitDirectory struct {
	path string
	info fs.FileInfo
}
type precommitSelection struct {
	directories []precommitDirectory
	invocation  GitInvocation
	command     string
	toolCWD     string
	gitRoot     string
	config      string
	common      precommitDirectory
	deny        string
	implicit    bool
}

func precommitNormalizeEvent(event map[string]any) map[string]any {
	copy := make(map[string]any, len(event)+2)
	for key, value := range event {
		copy[key] = value
	}
	for _, pair := range [][2]string{{"toolInput", "tool_input"}, {"toolName", "tool_name"}} {
		if _, exists := copy[pair[1]]; !exists {
			if value, exists := copy[pair[0]]; exists {
				copy[pair[1]] = value
			}
		}
	}
	return copy
}

func precommitCommand(event map[string]any) string {
	if input, ok := event["tool_input"].(map[string]any); ok {
		if command, ok := input["command"].(string); ok {
			return command
		}
	}
	command, _ := event["command"].(string)
	return command
}

func precommitWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
func precommitOpenDirectory(path string) (precommitDirectory, error) {
	canonical, err := installregistry.NormalizePath(path, "")
	if err != nil {
		return precommitDirectory{}, errors.New("precommit-directory-unavailable")
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return precommitDirectory{}, errors.New("precommit-directory-unavailable")
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !machineOrdinary(info, true) {
		return precommitDirectory{}, errors.New("precommit-directory-unavailable")
	}
	return precommitDirectory{canonical, info}, nil
}
func (d precommitDirectory) check() error {
	current, err := precommitOpenDirectory(d.path)
	if err != nil || current.path != d.path || !os.SameFile(d.info, current.info) || d.info.Mode() != current.info.Mode() {
		return errors.New("precommit-directory-changed")
	}
	return nil
}

type precommitOutput struct{ bytes.Buffer }

func (b *precommitOutput) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > 1024*1024 {
		return 0, errors.New("precommit-git-output-limit")
	}
	return b.Buffer.Write(raw)
}

// Only fixed readonly Git metadata operations reach this function. The user's
// command is never executable input. Diagnostic/configuration bytes stay private.
func precommitGit(ctx context.Context, cwd string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	base := []string{"--no-replace-objects", "--no-optional-locks", "-C", cwd, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"}
	command := exec.CommandContext(ctx, "git", append(base, args...)...)
	// Scope discovery ignores outer repository locators. Git writes are rejected
	// for such ambient inputs before discovery, rather than checking another repo.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "GIT_") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = source.OfflineGitEnv(command.Env)
	var out precommitOutput
	command.Stdout = &out
	command.Stderr = nil
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("precommit-git-metadata-unavailable")
	}
	return out.Bytes(), nil
}

func precommitAmbient(environment map[string]string) bool {
	for key := range environment {
		if strings.HasPrefix(strings.ToUpper(key), "GIT_") {
			return true
		}
	}
	return false
}

func precommitGitRoot(ctx context.Context, cwd, floor string) (string, bool, error) {
	raw, err := precommitGit(ctx, cwd, "rev-parse", "--show-toplevel")
	if err == nil {
		directory, err := precommitOpenDirectory(strings.TrimSpace(string(raw)))
		if err != nil || !precommitWithin(floor, directory.path) {
			return "", false, errors.New("precommit-git-root-outside-selection")
		}
		return directory.path, true, nil
	}
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	// An unreadable/broken actual repository is not a non-Git directory and
	// never inherits an enclosing project's governance after failed discovery.
	for path := cwd; precommitWithin(floor, path); path = filepath.Dir(path) {
		if _, e := os.Lstat(filepath.Join(path, ".git")); !errors.Is(e, fs.ErrNotExist) {
			return "", false, errors.New("precommit-git-root-unavailable")
		}
		if path == floor {
			break
		}
	}
	return "", false, nil
}

func precommitGovernedRoot(ctx context.Context, cwd, floor string) (string, bool, error) {
	git, found, err := precommitGitRoot(ctx, cwd, floor)
	if err != nil {
		return "", false, err
	}
	if found {
		_, err := os.Lstat(filepath.Join(git, ".tenetora"))
		return git, !errors.Is(err, fs.ErrNotExist), nil
	}
	for path := cwd; precommitWithin(floor, path); path = filepath.Dir(path) {
		if _, err := os.Lstat(filepath.Join(path, ".tenetora")); !errors.Is(err, fs.ErrNotExist) {
			return path, true, nil
		}
		if path == floor {
			break
		}
	}
	return cwd, false, nil
}

func precommitWorkingDirectory(event map[string]any, selected string, environment map[string]string) (string, error) {
	base := selected
	if value, ok := event["cwd"].(string); ok && value != "" {
		base = value
		if !filepath.IsAbs(base) {
			base = selected + string(filepath.Separator) + base
		}
	}
	candidates := []any{}
	if input, ok := event["tool_input"].(map[string]any); ok {
		for _, key := range []string{"workdir", "working_directory", "cwd"} {
			candidates = append(candidates, input[key])
		}
	}
	for _, key := range []string{"tool_cwd", "tool_working_directory", "workdir", "working_directory"} {
		candidates = append(candidates, event[key])
	}
	for _, raw := range candidates {
		value, ok := raw.(string)
		if !ok || strings.TrimSpace(value) == "" {
			continue
		}
		if value == "~" || strings.HasPrefix(value, "~/") {
			home := environment["HOME"]
			if home == "" {
				home = environment["USERPROFILE"]
			}
			if home == "" {
				return "", errors.New("precommit-tool-cwd-unavailable")
			}
			if value == "~" {
				value = home
			} else {
				value = home + string(filepath.Separator) + strings.TrimPrefix(value, "~/")
			}
		}
		if !filepath.IsAbs(value) {
			value = base + string(filepath.Separator) + value
		}
		return value, nil
	}
	return base, nil
}

func selectPrecommitStore(ctx context.Context, store *safeio.Store, event map[string]any, environment map[string]string) (*safeio.Store, *precommitSelection, bool, error) {
	selection := &precommitSelection{command: precommitCommand(event)}
	base, err := precommitOpenDirectory(store.Path())
	if err != nil {
		return store, selection, false, err
	}
	held, err := store.RootInfo()
	if err != nil || !os.SameFile(held, base.info) {
		return store, selection, false, errors.New("precommit-selected-root-changed")
	}
	selection.directories = append(selection.directories, base)
	raw, err := precommitWorkingDirectory(event, base.path, environment)
	if err != nil {
		return store, selection, false, err
	}
	cwd, err := precommitOpenDirectory(raw)
	if err != nil || !precommitWithin(base.path, cwd.path) {
		return store, selection, false, errors.New("precommit-tool-cwd-outside-selection")
	}
	selection.directories = append(selection.directories, cwd)
	selection.toolCWD = cwd.path
	cwdStore, err := safeio.Open(cwd.path)
	if err != nil {
		return store, selection, false, errors.New("precommit-tool-cwd-unavailable")
	}
	machine, machineErr := machineGovernance(ctx, cwdStore, environment)
	cwdStore.Close()
	if machineErr != nil || machine {
		return store, selection, false, machineErr
	}
	selection.invocation, err = ParseGitInvocation(selection.command, cwd.path)
	selection.implicit = selection.invocation.ImplicitIndex && selection.invocation.DenyCode == "implicit-git-index"
	if selection.invocation.Matched && (err != nil && !selection.implicit || precommitAmbient(environment)) {
		selection.deny = selection.invocation.DenyCode
		if selection.deny == "" {
			selection.deny = "unsupported-git-environment"
		}
		// Do not sanitize a Git locator and discover a different repository.
		return store, selection, true, nil
	}
	governed, present, err := precommitGovernedRoot(ctx, cwd.path, base.path)
	if err != nil && ctx.Err() == nil && selection.invocation.Matched {
		selection.deny = "git-target-unresolved"
		return store, selection, true, nil
	}
	if err != nil || !present {
		return store, selection, false, err
	}
	if selection.invocation.Matched {
		actual := cwd
		for _, step := range selection.invocation.DirectorySteps {
			if step == "" {
				continue
			}
			path := step
			if !filepath.IsAbs(path) {
				path = actual.path + string(filepath.Separator) + path
			}
			actual, err = precommitOpenDirectory(path)
			if err != nil || !precommitWithin(governed, actual.path) {
				selection.deny = "git-target-unresolved-or-outside-governance"
				break
			}
			selection.directories = append(selection.directories, actual)
		}
		if selection.deny == "" {
			target, found, e := precommitGitRoot(ctx, actual.path, governed)
			if e != nil || !found {
				selection.deny = "git-target-unresolved"
			} else {
				_, e = os.Lstat(filepath.Join(target, ".tenetora"))
				if errors.Is(e, fs.ErrNotExist) {
					return store, selection, false, nil
				}
				governed, selection.gitRoot = target, target
			}
		}
	}
	selected := store
	if governed != store.Path() {
		selected, err = safeio.Open(governed)
		if err != nil {
			return store, selection, false, errors.New("precommit-governance-unavailable")
		}
	}
	return selected, selection, true, nil
}

func (s *precommitSelection) check(ctx context.Context) error {
	for _, directory := range s.directories {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := directory.check(); err != nil {
			return err
		}
	}
	if s.gitRoot != "" && s.config != "" {
		raw, err := precommitGit(ctx, s.gitRoot, "config", "--null", "--list")
		if err != nil || string(raw) != s.config {
			return errors.New("precommit-git-configuration-changed")
		}
		common, err := precommitGit(ctx, s.gitRoot, "rev-parse", "--path-format=absolute", "--git-common-dir")
		if err != nil || strings.TrimSpace(string(common)) != s.common.path || s.common.check() != nil {
			return errors.New("precommit-git-common-directory-changed")
		}
	}
	return nil
}

func (s *precommitSelection) bindConfig(ctx context.Context) error {
	raw, err := precommitGit(ctx, s.gitRoot, "config", "--null", "--list")
	if err != nil {
		return err
	}
	for _, field := range bytes.Split(raw, []byte{0}) {
		key, value, _ := strings.Cut(string(field), "\n")
		key = strings.ToLower(key)
		if key == "core.worktree" || key == "core.hookspath" || key == "extensions.worktreeconfig" || key == "core.bare" && strings.EqualFold(value, "true") {
			return errors.New("unsupported-git-configuration")
		}
	}
	s.config = string(raw)
	common, err := precommitGit(ctx, s.gitRoot, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return err
	}
	s.common, err = precommitOpenDirectory(strings.TrimSpace(string(common)))
	if err != nil {
		return errors.New("precommit-git-common-directory-unavailable")
	}
	return nil
}

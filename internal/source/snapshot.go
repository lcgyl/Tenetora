// Package source fingerprints the actual Git worktree used by an observed
// check. This version is independent of old Python fingerprints.
package source

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// RepositoryEnv prevents an outer Git Hook from selecting a different index
// or object store. Other business environment is preserved for user checks.
func RepositoryEnv() []string {
	blocked := map[string]bool{}
	for _, key := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_PREFIX", "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_INTERNAL_SUPER_PREFIX"} {
		blocked[key] = true
	}
	var result []string
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if !blocked[strings.ToUpper(key)] {
			result = append(result, value)
		}
	}
	return result
}

// OfflineGitEnv prevents lazy fetches without requiring a Git version that
// recognizes the --no-lazy-fetch flag. Older Git still refuses every transport.
func OfflineGitEnv(environment []string) []string {
	result := make([]string, 0, len(environment)+2)
	for _, item := range environment {
		key, _, _ := strings.Cut(item, "=")
		if !strings.EqualFold(key, "GIT_NO_LAZY_FETCH") && !strings.EqualFold(key, "GIT_ALLOW_PROTOCOL") {
			result = append(result, item)
		}
	}
	return append(result, "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=")
}

// Inventory commands impose literal path semantics. Actual user checks keep
// their pathspec preferences while still losing ambient repository redirects.
func inventoryEnv() []string {
	blocked := map[string]bool{
		"GIT_LITERAL_PATHSPECS": true, "GIT_GLOB_PATHSPECS": true, "GIT_NOGLOB_PATHSPECS": true, "GIT_ICASE_PATHSPECS": true,
	}
	result := []string{}
	for _, item := range RepositoryEnv() {
		name, _, _ := strings.Cut(item, "=")
		if !blocked[strings.ToUpper(name)] {
			result = append(result, item)
		}
	}
	return OfflineGitEnv(result)
}

type boundedOutput struct {
	bytes.Buffer
	exceeded bool
}

var errGitOutputLimit = errors.New("Git source inventory failed or exceeded its limit")

func (value *boundedOutput) Write(data []byte) (int, error) {
	if value.Len()+len(data) > 16*1024*1024 {
		value.exceeded = true
		return len(data), nil
	}
	value.Buffer.Write(data)
	return len(data), nil
}

func git(root string, args ...string) ([]byte, error) {
	return gitContext(context.Background(), root, args...)
}

func gitContext(parent context.Context, root string, args ...string) ([]byte, error) {
	return gitInputContext(parent, root, nil, args...)
}

func gitInputContext(parent context.Context, root string, input []byte, args ...string) ([]byte, error) {
	return gitInputContextMode(parent, root, input, false, args...)
}

func gitInputContextMode(parent context.Context, root string, input []byte, allowNoIgnoreMatches bool, args ...string) ([]byte, error) {
	return gitInputContextEnv(parent, root, input, allowNoIgnoreMatches, inventoryEnv(), args...)
}

// GIT_CONFIG redirects only `git config`, not Git's repository consumers.
// Effective policy queries must see the same layered configuration as the
// check-ignore they describe, while preserving real command-scope overrides.
func gitEffectiveConfigContext(parent context.Context, root string, args ...string) ([]byte, error) {
	if len(args) == 0 || args[0] != "config" {
		return nil, errors.New("invalid effective Git config query")
	}
	env := []string{}
	for _, item := range inventoryEnv() {
		name, _, _ := strings.Cut(item, "=")
		if !strings.EqualFold(name, "GIT_CONFIG") {
			env = append(env, item)
		}
	}
	return gitInputContextEnv(parent, root, nil, false, env, args...)
}

func gitInputContextEnv(parent context.Context, root string, input []byte, allowNoIgnoreMatches bool, env []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	command := gitInventoryCommand(ctx, root, env, args)
	finishIndex, indexErr := prepareGuardIndexCommand(ctx, root, command, args)
	if indexErr != nil {
		return nil, errors.Join(indexErr, ctx.Err())
	}
	if input != nil {
		command.Stdin = bytes.NewReader(input)
	}
	var stdout boundedOutput
	command.Stdout = &stdout
	command.Stderr = nil // Do not echo possibly private Git diagnostics/configuration.
	err := command.Run()
	indexErr = finishIndex()
	if indexErr != nil {
		return nil, errors.Join(indexErr, ctx.Err())
	}
	var exited *exec.ExitError
	noMatches := allowNoIgnoreMatches && len(args) > 0 && args[0] == "check-ignore" && errors.As(err, &exited) && exited.ExitCode() == 1 && ctx.Err() == nil
	if stdout.exceeded {
		return nil, errors.Join(errGitOutputLimit, ctx.Err())
	}
	if err != nil && !noMatches {
		return nil, errors.Join(errors.New("Git source inventory failed or exceeded its limit"), ctx.Err())
	}
	return stdout.Bytes(), ctx.Err()
}

func gitInventoryCommand(ctx context.Context, root string, env, args []string) *exec.Cmd {
	base := []string{"--no-replace-objects", "--no-optional-locks"}
	// check-ignore's NUL stdin is a literal filename list, not pathspecs;
	// Git rejects the global literal magic for that command.
	if len(args) == 0 || args[0] != "check-ignore" {
		base = append(base, "--literal-pathspecs")
	}
	base = append(base, "-C", root, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false")
	command := exec.CommandContext(ctx, "git", append(base, args...)...)
	command.Env = env
	return command
}

// Snapshot is the whole-project compatibility entry used by observed execution.
// It shares the structured content capture used by the new guard protocol.
func Snapshot(root string) (string, error) {
	value, err := CaptureWorktree(root, nil, nil)
	if err != nil {
		return "", err
	}
	return value.Fingerprint, nil
}

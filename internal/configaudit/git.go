package configaudit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

type gitFacts struct {
	tracked   map[string]bool
	ignored   map[string]bool
	headToken bool
}

type boundedGitOutput struct {
	bytes.Buffer
	exceeded bool
}

func (output *boundedGitOutput) Write(data []byte) (int, error) {
	if output.Len()+len(data) > 8*1024*1024 {
		output.exceeded = true
		return len(data), nil
	}
	return output.Buffer.Write(data)
}

func gitCommand(parent context.Context, root string, input []byte, args ...string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	base := []string{"--no-replace-objects", "--no-optional-locks"}
	if len(args) == 0 || args[0] != "check-ignore" {
		base = append(base, "--literal-pathspecs")
	}
	base = append(base, "-C", root, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false")
	command := exec.CommandContext(ctx, "git", append(base, args...)...)
	command.Env = []string{}
	for _, item := range source.OfflineGitEnv(source.RepositoryEnv()) {
		key, _, _ := strings.Cut(item, "=")
		switch strings.ToUpper(key) {
		case "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS":
			continue
		}
		command.Env = append(command.Env, item)
	}
	command.Stdin = bytes.NewReader(input)
	var output boundedGitOutput
	command.Stdout = &output
	command.Stderr = nil // Git diagnostics can include private config values.
	err := command.Run()
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	if output.exceeded {
		return nil, -1, errors.New("config audit Git output exceeds byte limit")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return output.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return nil, -1, errors.New("config audit Git command is unavailable")
	}
	return output.Bytes(), 0, nil
}

func inspectGit(ctx context.Context, store *safeio.Store, paths []string) (gitFacts, error) {
	facts := gitFacts{tracked: map[string]bool{}, ignored: map[string]bool{}}
	_, code, err := gitCommand(ctx, store.Path(), nil, "rev-parse", "--show-toplevel")
	if err != nil || code != 0 {
		if ctx.Err() != nil {
			return facts, ctx.Err()
		}
		if _, markerErr := store.EntryKind(".git"); !errors.Is(markerErr, fs.ErrNotExist) {
			return facts, errors.New("config audit declared Git repository is unavailable")
		}
		return facts, nil // A directory without Git is a valid audit target.
	}
	// Restrict both queries to the same explicit selection. NUL records and
	// literal pathspecs preserve filenames containing spaces or Git magic.
	if len(paths) > 0 {
		args := append([]string{"ls-files", "-z", "--"}, paths...)
		raw, code, err := gitCommand(ctx, store.Path(), nil, args...)
		if err != nil || code != 0 {
			return facts, errors.New("config audit cannot read selected Git index entries")
		}
		selected := map[string]bool{}
		for _, path := range paths {
			selected[path] = true
		}
		for _, path := range strings.Split(string(raw), "\x00") {
			if path == "" {
				continue
			}
			if !selected[path] {
				return facts, errors.New("config audit Git index returned an unselected path")
			}
			facts.tracked[path] = true
		}
		raw, code, err = gitCommand(ctx, store.Path(), []byte(strings.Join(paths, "\x00")+"\x00"), "check-ignore", "--stdin", "-z")
		if err != nil || code != 0 && code != 1 {
			return facts, errors.New("config audit cannot read selected Git ignore decisions")
		}
		for _, path := range strings.Split(string(raw), "\x00") {
			if path == "" {
				continue
			}
			if !selected[path] {
				return facts, errors.New("config audit Git ignore returned an unselected path")
			}
			facts.ignored[path] = true
		}
	}
	// Unborn repositories have no HEAD and therefore no historical finding.
	_, headCode, headErr := gitCommand(ctx, store.Path(), nil, "rev-parse", "--verify", "HEAD")
	if headErr != nil {
		return facts, headErr
	}
	if headCode == 0 {
		raw, code, err := gitCommand(ctx, store.Path(), nil, "grep", "-Il", "glpat-", "HEAD", "--", ".mcp.json")
		if err != nil || code != 0 && code != 1 {
			return facts, errors.New("config audit cannot inspect selected HEAD configuration")
		}
		facts.headToken = code == 0 && len(bytes.TrimSpace(raw)) > 0
	}
	return facts, ctx.Err()
}

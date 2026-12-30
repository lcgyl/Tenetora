package source

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const lifecycleIgnorePolicyLimit = 1024 * 1024
const lifecyclePolicyFencedLimit = 1024

// The records are transient. Persist only their aggregate digest: neither Git
// configuration paths nor the potentially private ignore patterns leave this
// read-only observation boundary.
type lifecyclePolicyInput struct {
	Role, TargetSHA, ContentSHA string
}

// lifecycleIgnorePolicy binds the effective external inputs used by Git's
// check-ignore, not a second implementation of Git's pattern language. Local
// .gitignore files remain the lifecycle caller's tree/adapter snapshot inputs.
// Their transaction-owned rewrites must not invalidate this external fence.
func lifecycleIgnorePolicy(ctx context.Context, root string, fenced []string, repositoryFence ...string) (string, error) {
	store, err := safeio.Open(root)
	if err != nil {
		return "", errors.New("Git ignore policy root cannot be inspected")
	}
	defer store.Close()
	root = store.Path()

	infoRaw, err := gitContext(ctx, root, "rev-parse", "--path-format=absolute", "--git-path", "info/exclude")
	if err != nil {
		return "", err
	}
	infoPath := strings.TrimSuffix(string(infoRaw), "\n")
	if !lifecyclePolicyPath(infoPath) || !filepath.IsAbs(infoPath) {
		return "", errors.New("Git exclude metadata path is invalid")
	}

	// Ask Git to expand its own home syntax. An XDG value is already a literal
	// directory, so prefix relative values to prevent an initial tilde from
	// acquiring the different config-path expansion semantics.
	defaultExclude := "~/.config/git/ignore"
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		defaultExclude = filepath.Join(xdg, "git", "ignore")
		if !filepath.IsAbs(defaultExclude) {
			defaultExclude = "." + string(filepath.Separator) + defaultExclude
		}
	}
	globalRaw, err := gitEffectiveConfigContext(ctx, root, "config", "--null", "--path", "--default="+defaultExclude, "--get", "core.excludesfile")
	if err != nil {
		return "", err
	}
	if len(globalRaw) == 0 || globalRaw[len(globalRaw)-1] != 0 || bytes.Count(globalRaw, []byte{0}) != 1 {
		return "", errors.New("Git global exclude selection is invalid")
	}
	globalPath := string(globalRaw[:len(globalRaw)-1])
	ignoreCase, err := gitEffectiveConfigContext(ctx, root, "config", "--null", "--bool", "--default=false", "--get", "core.ignorecase")
	if err != nil || !bytes.Equal(ignoreCase, []byte("true\x00")) && !bytes.Equal(ignoreCase, []byte("false\x00")) {
		return "", errors.New("Git ignore matching configuration cannot be inspected")
	}

	inputs := []lifecyclePolicyInput{}
	for _, selected := range []struct{ role, path string }{{"repository-exclude", infoPath}, {"global-exclude", globalPath}} {
		if selected.path == "" && selected.role == "global-exclude" {
			// An explicitly empty core.excludesFile disables the global file.
			inputs = append(inputs, lifecyclePolicyInput{Role: selected.role, ContentSHA: reviewHash([]byte("disabled"))})
			continue
		}
		input, err := lifecyclePolicyFile(ctx, root, selected.role, selected.path, fenced)
		if err != nil {
			return "", err
		}
		if len(repositoryFence) == 1 && repositoryFence[0] != "" {
			if selected.role == "repository-exclude" && input.TargetSHA != repositoryFence[0] {
				return "", errors.New("Git repository exclude target differs from its selected machine version")
			}
			if input.TargetSHA == repositoryFence[0] {
				input.ContentSHA = reviewHash([]byte("caller-fenced-ignore"))
			}
		}
		inputs = append(inputs, input)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return reviewJSON(struct {
		Format, RootSHA, IgnoreCaseSHA string
		Inputs                         []lifecyclePolicyInput
	}{"tenetora-go-lifecycle-ignore-policy-v1", store.Fingerprint(), reviewHash(ignoreCase), inputs}), nil
}

func lifecyclePolicyPath(path string) bool {
	if path == "" || len(path) > 4096 || !utf8.ValidString(path) {
		return false
	}
	for _, char := range path {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

// Canonicalize an explicitly selected policy target, including an absent
// suffix. This accepts ordinary filesystem aliases but rejects broken aliases
// and all errors other than genuine absence. Missing files remain observations
// so creating the file later invalidates the fence.
func lifecyclePolicyCanonical(path string) (string, error) {
	if !lifecyclePolicyPath(path) {
		return "", errors.New("Git ignore policy path is invalid")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("Git ignore policy path cannot be resolved")
	}
	pending := []string{}
	current := abs
	for depth := 0; depth < 256; depth++ {
		_, err := os.Lstat(current)
		if err == nil {
			canonical, err := filepath.EvalSymlinks(current)
			if err != nil {
				return "", errors.New("Git ignore policy alias cannot be resolved")
			}
			for n := len(pending) - 1; n >= 0; n-- {
				canonical = filepath.Join(canonical, pending[n])
			}
			return canonical, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", errors.New("Git ignore policy path cannot be inspected")
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		pending = append(pending, filepath.Base(current))
		current = parent
	}
	return "", errors.New("Git ignore policy ancestry exceeds bound")
}

func validateLifecyclePolicyFenced(fenced []string) error {
	if len(fenced) > lifecyclePolicyFencedLimit || !slices.IsSorted(fenced) {
		return errors.New("migration caller-fenced policy list is invalid")
	}
	for n, relative := range fenced {
		if !CanonicalGitPath(relative) || n > 0 && fenced[n-1] == relative {
			return errors.New("migration caller-fenced policy path is invalid")
		}
	}
	return nil
}

func lifecyclePolicyFile(ctx context.Context, root, role, path string, fenced []string) (lifecyclePolicyInput, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	canonical, err := lifecyclePolicyCanonical(path)
	if err != nil {
		return lifecyclePolicyInput{}, err
	}
	input := lifecyclePolicyInput{Role: role, TargetSHA: reviewHash([]byte(canonical))}
	for _, relative := range fenced {
		if canonical == filepath.Join(root, filepath.FromSlash(relative)) {
			input.ContentSHA = reviewHash([]byte("caller-fenced-ignore"))
			return input, ctx.Err()
		}
	}
	info, err := os.Lstat(canonical)
	if errors.Is(err, fs.ErrNotExist) {
		input.ContentSHA = reviewHash([]byte("absent"))
		return input, ctx.Err()
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > lifecycleIgnorePolicyLimit {
		return input, errors.New("Git ignore policy input is unsafe or exceeds bound")
	}
	parent, err := safeio.Open(filepath.Dir(canonical))
	if err != nil {
		return input, errors.New("Git ignore policy parent cannot be inspected")
	}
	defer parent.Close()
	file, err := parent.OpenReadFile(filepath.Base(canonical), lifecycleIgnorePolicyLimit)
	if err != nil {
		return input, errors.New("Git ignore policy input cannot be read safely")
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !os.SameFile(info, before) {
		return input, errors.New("Git ignore policy input changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(file, lifecycleIgnorePolicyLimit+1))
	if err != nil || len(raw) > lifecycleIgnorePolicyLimit {
		return input, errors.New("Git ignore policy input cannot be read within bound")
	}
	after, err := file.Stat()
	live, liveErr := os.Stat(canonical)
	resolved, resolveErr := lifecyclePolicyCanonical(path)
	if err != nil || liveErr != nil || resolveErr != nil || resolved != canonical || !os.SameFile(before, after) || !os.SameFile(after, live) || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		return input, errors.New("Git ignore policy input changed during observation")
	}
	input.ContentSHA = reviewJSON(struct {
		Mode uint32
		Body string
	}{uint32(after.Mode()), reviewHash(raw)})
	return input, ctx.Err()
}

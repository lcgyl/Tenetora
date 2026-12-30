package source

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// LifecycleExclude identifies the repository-local policy for one untracked
// project lifecycle router. It contains observations, not write authority.
type LifecycleExclude struct {
	Project     string `json:"project"`
	SkillRoot   string `json:"skill_root"`
	RuntimePath string `json:"runtime_path,omitempty"`
	Repository  string `json:"repository"`
	CommonDir   string `json:"common_dir"`
	Pattern     string `json:"pattern"`
	Legacy      string `json:"legacy_pattern"`
	Tracked     bool   `json:"tracked"`
	Ignored     bool   `json:"ignored"`
}

const LifecycleExcludeFile = "info/exclude"

var ignorePathEscape = strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[", "]", "\\]", " ", "\\ ")

func InspectLifecycleExclude(ctx context.Context, project, skillRoot string) (LifecycleExclude, error) {
	return inspectLocalExclude(ctx, LifecycleExclude{Project: project, SkillRoot: skillRoot}, filepath.Join(skillRoot, "tenetora"))
}

func InspectRuntimeExclude(ctx context.Context, project, runtimePath string) (LifecycleExclude, error) {
	return inspectLocalExclude(ctx, LifecycleExclude{Project: project, RuntimePath: runtimePath}, runtimePath)
}

func inspectLocalExclude(ctx context.Context, result LifecycleExclude, router string) (LifecycleExclude, error) {
	project := result.Project
	repository, commonDir, err := projectExcludeRoots(ctx, project)
	if err != nil || commonDir == "" {
		return result, err
	}
	result.Repository, result.CommonDir = repository, commonDir
	projectRelative, err := filepath.Rel(project, router)
	if err != nil || !CanonicalGitPath(filepath.ToSlash(projectRelative)) {
		return result, errors.New("lifecycle router is outside the selected project")
	}
	relative, err := filepath.Rel(result.Repository, router)
	if err != nil || !CanonicalGitPath(filepath.ToSlash(relative)) {
		return result, errors.New("lifecycle router is outside the selected Git repository")
	}
	if result.RuntimePath != "" {
		result.Pattern = "/" + ignorePathEscape.Replace(filepath.ToSlash(relative))
	} else {
		// Keep the package-name suffix wildcard while escaping user path bytes.
		prefix := "/" + ignorePathEscape.Replace(filepath.ToSlash(filepath.Dir(relative))) + "/"
		result.Pattern, result.Legacy = prefix+"tenetora*", prefix+"agent-harness*"
	}

	tracked, err := gitContext(ctx, project, "ls-files", "-z", "--", filepath.ToSlash(projectRelative))
	if err != nil {
		return result, err
	}
	result.Tracked = len(tracked) != 0
	if result.Tracked {
		return result, nil
	}
	probe := filepath.ToSlash(projectRelative)
	raw, err := gitInputContextMode(ctx, project, []byte(probe+"\x00"), true, "check-ignore", "--no-index", "--stdin", "-z", "--verbose", "--non-matching")
	if err != nil {
		return result, err
	}
	fields := bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0})
	if len(fields) != 4 || string(fields[3]) != probe {
		return result, errors.New("Git lifecycle ignore results do not match the selected router")
	}
	result.Ignored = len(fields[2]) > 0 && fields[2][0] != '!'
	return result, ctx.Err()
}

func ScopedGitExcludes(project, repository string, parent string, patterns []string) ([]string, error) {
	relative, err := filepath.Rel(repository, filepath.Join(project, filepath.FromSlash(parent)))
	if err != nil || relative != "." && !CanonicalGitPath(filepath.ToSlash(relative)) {
		return nil, errors.New("publication artifact path is outside its selected repository")
	}
	prefix := "/"
	if relative != "." {
		prefix += ignorePathEscape.Replace(filepath.ToSlash(relative)) + "/"
	}
	result := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		result = append(result, prefix+pattern)
	}
	return result, nil
}

func ProjectRepositoryExclude(ctx context.Context, project string) (string, error) {
	_, common, err := projectExcludeRoots(ctx, project)
	if err != nil || common == "" {
		return "", err
	}
	return filepath.Join(common, filepath.FromSlash(LifecycleExcludeFile)), nil
}

func ProjectGitArtifactExcludes(ctx context.Context, project string, privateFiles []string) (string, []string, error) {
	repository, common, err := projectExcludeRoots(ctx, project)
	if err != nil || common == "" {
		return "", nil, err
	}
	var rules []string
	for _, file := range privateFiles {
		if !CanonicalGitPath(file) {
			return "", nil, errors.New("invalid private publication path")
		}
		relative := filepath.FromSlash(file)
		patterns, err := safeio.SameDirectoryPublicationArtifacts(filepath.Base(relative))
		if err != nil {
			return "", nil, err
		}
		selected, err := ScopedGitExcludes(project, repository, filepath.Dir(relative), patterns)
		if err != nil {
			return "", nil, err
		}
		rules = append(rules, selected...)
	}
	slices.Sort(rules)
	return filepath.Join(common, filepath.FromSlash(LifecycleExcludeFile)), slices.Compact(rules), ctx.Err()
}

func projectExcludeRoots(ctx context.Context, project string) (repository, commonDir string, returned error) {
	root, err := gitContext(ctx, project, "rev-parse", "--show-toplevel")
	if err != nil {
		if _, markerErr := os.Lstat(filepath.Join(project, ".git")); errors.Is(markerErr, fs.ErrNotExist) {
			return "", "", ctx.Err()
		}
		return "", "", err
	}
	common, err := gitContext(ctx, project, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", "", err
	}
	exclude, err := gitContext(ctx, project, "rev-parse", "--path-format=absolute", "--git-path", LifecycleExcludeFile)
	if err != nil {
		return "", "", err
	}
	repository = strings.TrimSuffix(string(root), "\n")
	commonDir = strings.TrimSuffix(string(common), "\n")
	excludePath := strings.TrimSuffix(string(exclude), "\n")
	// Git for Windows reports absolute paths with forward slashes. Normalize
	// that separator spelling before the exact-path checks; every other
	// requirement (absolute, already clean, inside the common directory)
	// still applies to the normalized value.
	for _, name := range []string{repository, commonDir, excludePath} {
		normalized := filepath.Clean(filepath.FromSlash(name))
		if !lifecyclePolicyPath(normalized) || !filepath.IsAbs(normalized) || normalized != filepath.Clean(normalized) || filepath.ToSlash(normalized) != filepath.ToSlash(name) {
			return "", "", errors.New("Git worktree or exclude path is invalid")
		}
	}
	repository = filepath.Clean(filepath.FromSlash(repository))
	commonDir = filepath.Clean(filepath.FromSlash(commonDir))
	excludePath = filepath.Clean(filepath.FromSlash(excludePath))
	if filepath.Join(commonDir, filepath.FromSlash(LifecycleExcludeFile)) != excludePath {
		return "", "", errors.New("Git lifecycle exclude is outside the selected common directory")
	}
	return repository, commonDir, ctx.Err()
}

func RenderLifecycleExclude(raw []byte, selectors []LifecycleExclude) []byte {
	result := bytes.Clone(raw)
	for _, selected := range selectors {
		if selected.Tracked {
			continue
		}
		canonical, legacy := []byte(selected.Pattern), []byte(selected.Legacy)
		retained, seen := make([]byte, 0, len(result)), false
		for len(result) != 0 {
			line, rest, found := bytes.Cut(result, []byte{'\n'})
			result = rest
			pattern := bytes.TrimSpace(line)
			if len(legacy) != 0 && bytes.Equal(pattern, legacy) || seen && bytes.Equal(pattern, canonical) {
				continue
			}
			seen = seen || bytes.Equal(pattern, canonical)
			retained = append(retained, line...)
			if found {
				retained = append(retained, '\n')
			}
		}
		if !seen && !selected.Ignored {
			if n := len(retained); n != 0 && retained[n-1] != '\n' && retained[n-1] != '\r' {
				retained = append(retained, '\n')
			}
			retained = append(retained, canonical...)
			retained = append(retained, '\n')
		}
		result = retained
	}
	return result
}

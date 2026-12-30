package projectdiscovery

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// These are the seven actual project-router locations in the frozen source.
// The eighth platform dsh has no project-router locator in that contract.
var projectSkillDirectories = []struct{ tool, directory string }{
	{"agents", ".agents/skills"}, {"codex", ".codex/skills"}, {"claude", ".claude/skills"}, {"cursor", ".cursor/skills"}, {"opencode", ".opencode/skills"}, {"pi", ".pi/skills"}, {"zcode", ".zcode/skills"},
}

func candidateMarkers() []string {
	result := []string{".codex/hooks.json", ".cursor/hooks.json", ".opencode/plugins/tenetora.js", ".opencode/plugins/agent-harness.js", ".pi/extensions/tenetora.ts"}
	for _, item := range projectSkillDirectories {
		for _, name := range []string{"tenetora", "agent-harness"} {
			result = append(result, item.directory+"/"+name+"/SKILL.md")
		}
	}
	return result
}
func readRouter(ctx context.Context, store *safeio.Store, path string) (string, fs.FileInfo, error) {
	file, err := store.OpenReadFile(path, 1024*1024*1024)
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", nil, err
	}
	reader := bufio.NewReaderSize(file, 4096)
	var text strings.Builder
	for index := 0; index < 4096; index++ {
		if index%256 == 0 {
			if err := ctx.Err(); err != nil {
				return "", nil, err
			}
		}
		char, width, err := reader.ReadRune()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", nil, err
		}
		if char == utf8.RuneError && width == 1 {
			return "", nil, errors.New("router skill header is not valid UTF-8")
		}
		text.WriteRune(char)
	}
	// File identity is pinned by OpenReadFile; a changing header cannot be
	// accepted between read and observation, including same-byte replacement.
	actual, err := store.OpenReadFile(path, 1024*1024*1024)
	if err != nil {
		return "", nil, err
	}
	defer actual.Close()
	after, err := actual.Stat()
	if err != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) || info.Mode() != after.Mode() {
		return "", nil, errors.New("router skill changed during observation")
	}
	return text.String(), info, nil
}
func detectAt(ctx context.Context, store *safeio.Store, root *os.Root) (map[string][]string, []inputVersion, []Warning, error) {
	result := map[string][]string{}
	inputs := []inputVersion{}
	warnings := []Warning{}
	for _, item := range projectSkillDirectories {
		for _, name := range []string{"tenetora", "agent-harness"} {
			if err := ctx.Err(); err != nil {
				return result, inputs, warnings, err
			}
			path := item.directory + "/" + name + "/SKILL.md"
			info, err := root.Lstat(path)
			if errors.Is(err, fs.ErrNotExist) {
				inputs = append(inputs, inputVersion{path: path})
				continue
			}
			if err != nil {
				warnings = append(warnings, Warning{store.Path() + "/" + path, "surface-unreadable", "Router input was not inspected."})
				inputs = append(inputs, inputVersion{path: path})
				continue
			}
			inputs = append(inputs, inputVersion{path: path, info: info})
			text, actual, err := readRouter(ctx, store, path)
			if err != nil {
				if ctx.Err() != nil {
					return result, inputs, warnings, ctx.Err()
				}
				warnings = append(warnings, Warning{store.Path() + "/" + path, "surface-unreadable", "Router input is unreadable, redirected or invalid UTF-8."})
				continue
			}
			if !os.SameFile(info, actual) {
				return result, inputs, warnings, errors.New("router input identity changed during observation")
			}
			sum := sha256.Sum256([]byte(text))
			inputs[len(inputs)-1].contentDigest = hex.EncodeToString(sum[:])
			title := "# Tenetora"
			if name == "agent-harness" {
				title = "# Agent Harness"
			}
			if strings.Contains(text, "name: "+name) && (strings.Contains(text, title) || name == "agent-harness" && strings.Contains(text, "# Tenetora")) {
				result[item.tool] = []string{"project"}
			}
		}
	}
	return result, inputs, warnings, nil
}

// DetectSurfaces performs a fresh advisory router observation. A mere hooks,
// plugins or skill directory name is never sufficient installed-surface proof.
func DetectSurfaces(ctx context.Context, path string) (map[string][]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, root, info, err := openSelected(path)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	defer root.Close()
	result, _, warnings, err := detectAt(ctx, store, root)
	if err != nil {
		return nil, err
	}
	if err := selectedStill(store.Path(), info); err != nil {
		return nil, err
	}
	if len(warnings) > 0 {
		return result, errors.New("one or more project router surfaces could not be inspected")
	}
	return result, nil
}

package installunit

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const openCodeConfigMax = 512 * 1024

func checkOpenCodeRetirementReferences(ctx context.Context, s *selected, projects []string, adapter string) error {
	for _, name := range []string{"config.json", "opencode.json", "opencode.jsonc"} {
		if err := readOpenCodeRetirementConfig(ctx, s.target, path.Join(s.binding.Target, name), adapter); err != nil {
			return err
		}
	}
	projects = append(slices.Clone(projects), s.options.Root)
	slices.Sort(projects)
	for _, project := range slices.Compact(projects) {
		store, err := safeio.Open(project)
		if err != nil {
			return err
		}
		if store.Path() != filepath.Clean(project) {
			return errors.Join(safeio.ErrChanged, store.Close())
		}
		for _, name := range []string{"opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc"} {
			if err := readOpenCodeRetirementConfig(ctx, store, name, adapter); err != nil {
				return errors.Join(err, store.Close())
			}
		}
		if err := store.Close(); err != nil {
			return err
		}
	}
	if config := s.options.Environment["OPENCODE_CONFIG"]; config != "" {
		name, err := installregistry.NormalizePath(config, s.options.Homes.UserHome)
		if err != nil {
			return err
		}
		store, err := safeio.Open(filepath.Dir(name))
		if err != nil {
			return err
		}
		err = readOpenCodeRetirementConfig(ctx, store, filepath.Base(name), adapter)
		if err := errors.Join(err, store.Close()); err != nil {
			return err
		}
	}
	if config := s.options.Environment["OPENCODE_CONFIG_CONTENT"]; config != "" {
		return checkOpenCodeRetirementConfig([]byte(config), s.options.Root, adapter)
	}
	return nil
}

func readOpenCodeRetirementConfig(ctx context.Context, store *safeio.Store, name, adapter string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, input, err := store.SelectInput(ctx, name, openCodeConfigMax, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
		return nil
	}
	if err != nil {
		return err
	}
	directory := filepath.Dir(filepath.Join(store.Path(), filepath.FromSlash(name)))
	return errors.Join(checkOpenCodeRetirementConfig(raw, directory, adapter), input.Check(ctx, store, name), input.Close())
}

func checkOpenCodeRetirementConfig(raw []byte, directory, adapter string) error {
	var document map[string]any
	if len(raw) > openCodeConfigMax || strictjson.DecodeBounded(openCodeJSONC(raw), &document, openCodeConfigMax) != nil || document == nil {
		return errors.New("OpenCode configuration cannot be checked for plugin references")
	}
	value, present := document["plugin"]
	if !present {
		return nil
	}
	plugins, ok := value.([]any)
	if !ok {
		return errors.New("OpenCode plugin configuration has an unsupported shape")
	}
	for _, plugin := range plugins {
		if pair, ok := plugin.([]any); ok && len(pair) != 0 {
			plugin = pair[0]
		}
		specifier, ok := plugin.(string)
		if !ok {
			return errors.New("OpenCode plugin configuration has an unsupported entry")
		}
		selected := filepath.FromSlash(specifier)
		if strings.HasPrefix(specifier, "file:") {
			uri, err := url.Parse(specifier)
			if err != nil || uri.Host != "" && uri.Host != "localhost" {
				return errors.New("OpenCode plugin file URL cannot be checked")
			}
			selected = filepath.FromSlash(uri.Path)
			if filepath.VolumeName(adapter) != "" && len(selected) > 2 && selected[2] == ':' {
				selected = selected[1:]
			}
		}
		if !filepath.IsAbs(selected) {
			if !strings.HasPrefix(specifier, "./") && !strings.HasPrefix(specifier, "../") &&
				!strings.HasPrefix(specifier, ".\\") && !strings.HasPrefix(specifier, "..\\") {
				continue
			}
			selected = filepath.Join(directory, selected)
		}
		selected = filepath.Clean(selected)
		if relative, err := filepath.Rel(filepath.Clean(adapter), selected); err == nil && relative == "." {
			return errors.New("OpenCode user configuration explicitly references this adapter")
		}
		if canonical, err := installregistry.NormalizePath(selected, ""); err == nil {
			selected = canonical
		} else if canonical, err := filepath.EvalSymlinks(selected); err == nil {
			selected = canonical
		}
		if relative, err := filepath.Rel(filepath.Clean(adapter), selected); err == nil && relative == "." {
			return errors.New("OpenCode user configuration explicitly references this adapter")
		}
	}
	return nil
}

// OpenCode reads JSONC with comments and trailing commas. Decode a private
// copy to inspect plugin references, leaving the authored bytes untouched.
func openCodeJSONC(raw []byte) []byte {
	raw = []byte(strings.TrimPrefix(string(raw), "\ufeff"))
	quoted := false
	for i := 0; i < len(raw); i++ {
		switch {
		case quoted && raw[i] == '\\':
			i++
		case raw[i] == '"':
			quoted = !quoted
		case !quoted && raw[i] == '/' && i+1 < len(raw):
			end := i + 2
			switch raw[i+1] {
			case '/':
				for end < len(raw) && raw[end] != '\n' && raw[end] != '\r' {
					end++
				}
			case '*':
				for end+1 < len(raw) && (raw[end] != '*' || raw[end+1] != '/') {
					end++
				}
				if end+1 >= len(raw) {
					return nil
				}
				end += 2
			default:
				continue
			}
			for n := i; n < end; n++ {
				raw[n] = ' '
			}
			i = end - 1
		}
	}
	quoted = false
	for i := 0; i < len(raw); i++ {
		switch {
		case quoted && raw[i] == '\\':
			i++
		case raw[i] == '"':
			quoted = !quoted
		case !quoted && raw[i] == ',':
			next := i + 1
			for next < len(raw) && strings.ContainsRune(" \t\r\n", rune(raw[next])) {
				next++
			}
			if next < len(raw) && (raw[next] == ']' || raw[next] == '}') {
				raw[i] = ' '
			}
		}
	}
	return raw
}

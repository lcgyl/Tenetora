package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/hook"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func cursorPathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Cursor user hooks start in its config directory. Select only an SDK workspace
// consistent with the actual tool cwd, rather than adopting that process cwd.
// The shared handler reopens and fences the chosen root before any mutation.
func cursorHookProject(ctx context.Context, mode string, raw []byte, requested string, explicit bool) (string, error) {
	var event map[string]any
	if strictjson.Decode(raw, &event) != nil || event == nil {
		return "", errors.New("Cursor callback input is unavailable")
	}
	roots, err := hook.CursorWorkspaceRoots(event)
	if err != nil {
		return "", err
	}
	canonical := func(path string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !filepath.IsAbs(path) {
			return "", errors.New("Cursor project locator is not absolute")
		}
		store, err := safeio.Open(path)
		if err != nil {
			return "", errors.New("Cursor project locator is unavailable")
		}
		defer store.Close()
		return store.Path(), nil
	}
	selectedRoots := []string{}
	seen := map[string]bool{}
	for _, root := range roots {
		path, err := canonical(root)
		if err != nil {
			return "", err
		}
		if !seen[path] {
			selectedRoots = append(selectedRoots, path)
			seen[path] = true
		}
	}
	cwd := ""
	if value, present := event["cwd"]; present {
		path, ok := value.(string)
		if !ok {
			return "", errors.New("Cursor tool directory is unavailable")
		}
		cwd, err = canonical(path)
		if err != nil {
			return "", err
		}
	} else if mode == "pre-tool-commit" {
		return "", errors.New("Cursor shell directory is required")
	}
	if explicit {
		selected, err := canonical(requested)
		if err != nil {
			return "", err
		}
		if len(selectedRoots) > 0 && !seen[selected] || cwd != "" && !cursorPathWithin(selected, cwd) {
			return "", errors.New("Explicit Cursor project does not match the SDK workspace")
		}
		return selected, nil
	}
	if cwd != "" {
		if len(selectedRoots) == 0 {
			return cwd, nil
		}
		matching := []string{}
		for _, root := range selectedRoots {
			if cursorPathWithin(root, cwd) {
				matching = append(matching, root)
			}
		}
		if len(matching) == 1 {
			return matching[0], nil
		}
		return "", errors.New("Cursor tool directory has no unambiguous workspace")
	}
	if len(selectedRoots) == 1 {
		return selectedRoots[0], nil
	}
	return "", errors.New("Cursor workspace selection is missing or ambiguous")
}

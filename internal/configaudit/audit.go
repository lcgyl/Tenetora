// Package configaudit implements the deterministic audit-configs inspection
// and reconcile proposal contract. It never applies entrypoint replacements.
package configaudit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const maxFileBytes = 8 * 1024 * 1024
const maxTotalBytes = 64 * 1024 * 1024
const maxFiles = 10000

var projectFiles = []string{"AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "CLAUDE.local.md", ".mcp.json", "opencode.json", "opencode.toml", ".codex/config.toml", ".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md"}
var scanDirectories = []string{".tenetora", ".claude/rules", ".cursor/rules"}

// Options makes machine detection inputs explicit. An empty UserHome or
// SearchPath disables that detection source; the library never chooses the
// invoking process's home or PATH implicitly. No home file contents are read.
type Options struct {
	UserHome   string
	SearchPath string
	ZCodeHome  string
	Reconcile  bool
}

type Tool struct {
	Detected bool     `json:"detected"`
	Commands []string `json:"commands"`
	Signals  []string `json:"signals"`
}

type File struct {
	Path     string   `json:"path"`
	Tracked  bool     `json:"tracked"`
	Ignored  bool     `json:"ignored"`
	Findings []string `json:"findings"`
}

type HistoryFinding struct {
	Path    string `json:"path"`
	Finding string `json:"finding"`
}

type Report struct {
	Root             string           `json:"root"`
	HarnessExists    bool             `json:"harness_exists"`
	DetectedTools    map[string]Tool  `json:"detected_tools"`
	Files            []File           `json:"files"`
	HistoryFindings  []HistoryFinding `json:"history_findings"`
	ReconcilePlan    *Plan            `json:"reconcile_plan,omitempty"`
	ReconcileActions []string         `json:"reconcile_actions,omitempty"`
}

// Audit inspects only the frozen project file selection. Findings contain
// labels, never matched secret values. An unreadable, redirected, or oversized
// input fails explicitly instead of being presented as a clean inspection.
func Audit(ctx context.Context, root string, options Options) (Report, error) {
	result := Report{DetectedTools: map[string]Tool{}, Files: []File{}, HistoryFindings: []HistoryFinding{}}
	if !utf8.ValidString(root) || !utf8.ValidString(options.UserHome) || !utf8.ValidString(options.SearchPath) || !utf8.ValidString(options.ZCodeHome) {
		return result, errors.New("config audit paths must be valid UTF-8")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	store, err := safeio.Open(root)
	if err != nil {
		return result, errors.New("config audit project root is unavailable")
	}
	defer store.Close()
	result.Root = store.Path()
	result.HarnessExists, err = entryExists(store, ".tenetora")
	if err != nil {
		return result, err
	}
	paths, err := collect(ctx, store)
	if err != nil {
		return result, err
	}
	git, err := inspectGit(ctx, store, paths)
	if err != nil {
		return result, err
	}
	var total int
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		raw, err := store.ReadFile(path, maxFileBytes)
		if err != nil {
			return result, fmt.Errorf("config audit cannot safely read %s", path)
		}
		total += len(raw)
		if total > maxTotalBytes {
			return result, errors.New("config audit selected content exceeds byte limit")
		}
		result.Files = append(result.Files, File{path, git.tracked[path], git.ignored[path], ScanText(strings.ToValidUTF8(string(raw), ""))})
	}
	if git.headToken {
		result.HistoryFindings = append(result.HistoryFindings, HistoryFinding{"HEAD:.mcp.json", "gitlab-token-pattern"})
	}
	result.DetectedTools, err = detectTools(ctx, store, options)
	if err != nil {
		return result, err
	}
	if options.Reconcile {
		plan, err := buildPlan(ctx, store, git)
		if err != nil {
			return result, err
		}
		result.ReconcilePlan = &plan
	}
	return result, ctx.Err()
}

func entryExists(store *safeio.Store, path string) (bool, error) {
	_, err := store.EntryKind(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("config audit entry is unsafe: %s", path)
	}
	return true, nil
}

func collect(ctx context.Context, store *safeio.Store) ([]string, error) {
	selected := map[string]bool{}
	for _, path := range projectFiles {
		mode, err := store.EntryKind(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("config audit entry is unsafe: %s", path)
		}
		if mode.IsRegular() {
			selected[path] = true
		}
	}
	// All selected directories, including their entries, share one budget.
	count := 0
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if depth > 64 {
			return errors.New("config audit selected tree exceeds depth limit")
		}
		mode, err := store.EntryKind(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("config audit directory is unsafe: %s", path)
		}
		if !mode.IsDir() {
			return nil
		}
		entries, err := store.ReadDirBounded(ctx, path, maxFiles-count)
		if err != nil {
			return fmt.Errorf("config audit cannot list selected directory: %s", path)
		}
		count += len(entries)
		if count > maxFiles {
			return errors.New("config audit selected tree exceeds entry limit")
		}
		for _, entry := range entries {
			child := path + "/" + entry.Name()
			mode, err := store.EntryKind(child)
			if err != nil {
				return fmt.Errorf("config audit entry is unsafe: %s", child)
			}
			if mode.IsDir() {
				if err := walk(child, depth+1); err != nil {
					return err
				}
			} else {
				selected[child] = true
			}
		}
		return nil
	}
	for _, path := range scanDirectories {
		if err := walk(path, 0); err != nil {
			return nil, err
		}
	}
	if len(selected) > maxFiles {
		return nil, errors.New("config audit selected files exceed entry limit")
	}
	paths := make([]string, 0, len(selected))
	for path := range selected {
		paths = append(paths, filepath.ToSlash(path))
	}
	slices.Sort(paths)
	return paths, nil
}

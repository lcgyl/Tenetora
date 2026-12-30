package configaudit

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

var toolOrder = []string{"codex", "claude", "cursor", "opencode", "pi", "zcode", "generic"}
var toolCommands = map[string][]string{"codex": {"codex"}, "claude": {"claude", "claude-code"}, "cursor": {"cursor"}, "opencode": {"opencode"}, "pi": {"pi"}, "zcode": {"zcode"}}
var toolSignals = map[string][]string{"codex": {"AGENTS.md"}, "claude": {"CLAUDE.md", "CLAUDE.local.md", ".claude"}, "cursor": {"AGENTS.md", ".cursor"}, "opencode": {"opencode.json", ".opencode", "opencode.toml"}, "pi": {".pi"}, "zcode": {".zcode"}}

func detectTools(ctx context.Context, store *safeio.Store, options Options) (map[string]Tool, error) {
	result := map[string]Tool{}
	var home *safeio.Store
	if options.UserHome != "" {
		var err error
		home, err = safeio.Open(options.UserHome)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("config audit selected user home is unavailable")
		}
		if home != nil {
			defer home.Close()
		}
	}
	for _, tool := range toolOrder {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if tool == "generic" {
			result[tool] = Tool{true, []string{}, []string{"always"}}
			continue
		}
		value := Tool{Commands: []string{}, Signals: []string{}}
		for _, command := range toolCommands[tool] {
			if commandExists(command, options.SearchPath) {
				value.Commands = append(value.Commands, command)
			}
		}
		for _, path := range toolSignals[tool] {
			exists, err := entryExists(store, path)
			if err != nil {
				return nil, err
			}
			if exists {
				value.Signals = append(value.Signals, path)
			}
		}
		if tool == "codex" || tool == "claude" || tool == "pi" || tool == "zcode" {
			if tool == "zcode" && options.ZCodeHome != "" {
				value.Signals = append(value.Signals, "$ZCODE_HOME")
			} else if home != nil {
				exists, err := entryExists(home, "."+tool)
				if err != nil {
					return nil, err
				}
				if exists {
					value.Signals = append(value.Signals, "~/."+tool)
				}
			}
		}
		if tool == "zcode" && home != nil {
			exists, err := entryExists(home, "Library/Application Support/ZCode")
			if err != nil {
				return nil, err
			}
			if exists {
				value.Signals = append(value.Signals, "~/Library/Application Support/ZCode")
			}
		}
		value.Detected = len(value.Commands) > 0 || len(value.Signals) > 0
		result[tool] = value
	}
	return result, nil
}

// Detection observes executable metadata only and never invokes host tools.
// Empty and relative PATH segments are excluded to avoid cwd-based ambiguity.
func commandExists(command, searchPath string) bool {
	for _, directory := range filepath.SplitList(searchPath) {
		if !filepath.IsAbs(directory) {
			continue
		}
		extensions := []string{""}
		if runtime.GOOS == "windows" {
			extensions = []string{".com", ".exe", ".bat", ".cmd"}
		}
		for _, extension := range extensions {
			info, err := os.Stat(filepath.Join(directory, command+extension))
			if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0111 != 0) {
				return true
			}
		}
	}
	return false
}

func chinese(language string) bool {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "zh", "zh-cn", "zh-hans", "chinese", "中文":
		return true
	}
	return false
}

package environmentstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type hookLocationOutput struct {
	bytes.Buffer
	exceeded bool
}

func (b *hookLocationOutput) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > 64*1024 {
		b.exceeded = true
		return len(raw), nil
	}
	return b.Buffer.Write(raw)
}

// This built-in Git query respects core.hooksPath and linked-worktree common
// directories. It executes neither hooks nor the command found in old state.
func EffectiveHooksDirectory(ctx context.Context, options Options) (string, string) {
	return effectiveHooksDirectory(ctx, options)
}

func effectiveHooksDirectory(ctx context.Context, options Options) (string, string) {
	git := executable("git", options.Environment)
	if git == "" {
		return "", "git-unavailable"
	}
	op, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(op, git, "--no-replace-objects", "--no-optional-locks", "-C", options.Root, "-c", "core.fsmonitor=false", "rev-parse", "--git-path", "hooks")
	cmd.Env = source.OfflineGitEnv(source.RepositoryEnv())
	var out hookLocationOutput
	cmd.Stdout = &out
	err := cmd.Run()
	if op.Err() != nil || out.exceeded {
		return "", "unavailable"
	}
	if err != nil {
		if _, statErr := os.Lstat(filepath.Join(options.Root, ".git")); errors.Is(statErr, os.ErrNotExist) {
			return "", "not-git"
		}
		return "", "unavailable"
	}
	// Git adds one terminator, not arbitrary leading/trailing path whitespace.
	location := strings.TrimSuffix(out.String(), "\n")
	if runtime.GOOS == "windows" {
		location = strings.TrimSuffix(location, "\r")
	}
	if location == "" || !utf8.ValidString(location) || strings.IndexFunc(location, unicode.IsControl) >= 0 {
		return "", "unsafe"
	}
	if !filepath.IsAbs(location) {
		location = filepath.Join(options.Root, location)
	}
	location, err = installregistry.NormalizePath(location, options.Homes.UserHome)
	if err != nil {
		return "", "unsafe"
	}
	return location, "ready"
}

func commitHookDecision(options Options) (string, string) {
	raw, err := readAbsolute(filepath.Join(options.Root, ".tenetora/state/commit-hooks.json"), options.Homes.UserHome, 64*1024)
	if absent(err) {
		return "pending", "missing"
	}
	if err != nil {
		return "pending", "invalid"
	}
	var object map[string]json.RawMessage
	var decision string
	if strictjson.Decode(raw, &object) != nil || object == nil || json.Unmarshal(object["decision"], &decision) != nil || !slices.Contains([]string{"install", "defer", "decline", "pending"}, decision) {
		return "pending", "invalid"
	}
	// This legacy ordinary preference may suppress an optional reminder. It
	// supplies no launcher, proof, trust hash or execution authorization.
	return decision, "ordinary-preference"
}

func collectCommitHooks(ctx context.Context, report *Report, options Options) {
	value := CommitHookSnapshot{Snapshot: emptySnapshot("not-inspected"), Hooks: []CommitHookFile{}}
	value.Decision, value.DecisionSource = commitHookDecision(options)
	value.Counts["decision_"+value.Decision] = 1
	value.Directory, value.Status = effectiveHooksDirectory(ctx, options)
	if value.DecisionSource == "invalid" {
		value.Problems = append(value.Problems, "commit-hook-preference-invalid")
		addFinding(report, "commit-hook-preference-invalid", "attention", "all", "project", "Commit Hook preference is invalid; no reminder suppression was applied.", []string{"commit-hook-preference=invalid"}, true)
	}
	if value.Status != "ready" {
		report.CommitHook = value
		return
	}
	value.Status = "missing"
	store, err := safeio.Open(value.Directory)
	if err == nil {
		defer store.Close()
		for _, name := range []string{"pre-commit", "commit-msg"} {
			item := CommitHookFile{Name: name, Status: "missing"}
			raw, readErr := store.ReadFile(name, 64*1024)
			if absent(readErr) {
				value.Hooks = append(value.Hooks, item)
				continue
			}
			mode, modeErr := store.EntryKind(name)
			if readErr != nil || modeErr != nil || !utf8.Valid(raw) {
				item.Status = "unsafe"
				value.Counts["unsafe"]++
			} else {
				item.Status = "present-unverified"
				item.Executable = runtime.GOOS == "windows" || mode.Perm()&0111 != 0
				for _, line := range strings.Split(string(raw), "\n") {
					if slices.Contains([]string{"# Tenetora managed hook", "# Agent Harness managed hook"}, strings.TrimSpace(line)) {
						item.Managed = true
					}
				}
				value.Counts["present"]++
				value.Counts["bytes"] += len(raw)
				if item.Managed {
					value.Counts["managed"]++
				}
			}
			value.Hooks = append(value.Hooks, item)
		}
	} else if !absent(err) {
		value.Counts["unsafe"]++
	}
	switch {
	case value.Counts["unsafe"] > 0:
		value.Status = "unsafe"
		addFinding(report, "commit-hook-source-unsafe", "attention", "all", "project", "The effective Git Hook source is unsafe or unreadable.", []string{"commit-hooks=unsafe"}, true)
	case value.Counts["present"] > 0:
		value.Status = "present-unverified"
	}
	// A foreign or marker-only script does not fulfill the selected native
	// installation. The actual template producer/validator is owned by T34.
	if value.Decision != "decline" {
		code, message := "commit-hooks-decision-pending", "The local commit Hook installation decision is pending."
		if value.Decision == "defer" {
			code, message = "commit-hooks-deferred", "Commit Hook installation was deferred."
		}
		if value.Decision == "install" {
			code, message = "commit-hooks-installation-incomplete", "The selected commit Hook installation is incomplete."
		}
		addFinding(report, code, "attention", "all", "project", message, []string{"commit-hook-decision=" + value.Decision, "effective-hooks=native-template-not-verified"}, true)
	}
	// Presence, executable bits and a management marker never prove that the
	// current native template or guard actually ran. T34 binds its own producer.
	report.CommitHook = value
}

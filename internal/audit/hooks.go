package audit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

type hookOutput struct {
	bytes.Buffer
	exceeded bool
}

func (value *hookOutput) Write(raw []byte) (int, error) {
	if value.Len()+len(raw) > 64*1024 {
		value.exceeded = true
		return len(raw), nil
	}
	return value.Buffer.Write(raw)
}

// hooksDirectory runs only Git's read-only location query. It never runs a
// hook, user alias, external command from evidence, filter, or repository script.
func hooksDirectory(parent context.Context, root string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "git", "--no-replace-objects", "--no-optional-locks", "-C", root, "-c", "core.fsmonitor=false", "rev-parse", "--git-path", "hooks")
	command.Env = source.OfflineGitEnv(source.RepositoryEnv())
	var output hookOutput
	command.Stdout = &output
	err := command.Run()
	if ctx.Err() != nil {
		return "", false, ctx.Err()
	}
	if output.exceeded {
		return "", false, errors.New("Git hook location exceeds bound")
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return "", false, nil
	}
	if err != nil {
		return "", false, errors.New("Git hook observation is unavailable")
	}
	location := strings.TrimSpace(output.String())
	if location == "" || !utf8.ValidString(location) || strings.IndexFunc(location, unicode.IsControl) >= 0 {
		return "", false, errors.New("Git hook location is invalid")
	}
	if !filepath.IsAbs(location) {
		location = filepath.Join(root, location)
	}
	return location, true, nil
}

func (a *auditor) hooks() {
	location, git, err := hooksDirectory(a.ctx, a.store.Path())
	if err != nil {
		if a.exists(".git") {
			a.blocked("Git hooks could not be inspected")
		}
		return
	}
	if !git {
		return
	}
	configured := map[string]bool{}
	legacy := []string{}
	for _, selected := range []string{".pre-commit-config.yaml", ".pre-commit-config.tenetora.yaml", ".pre-commit-config.agent-harness.yaml"} {
		text := a.text(selected)
		if strings.Contains(text, "tenetora guard --action commit") {
			configured["pre-commit"] = true
			if strings.Contains(text, "--commit-message-file") || strings.Contains(text, "stages: [commit-msg]") {
				configured["commit-msg"] = true
			}
		}
		if selected != ".pre-commit-config.tenetora.yaml" && (strings.Contains(text, "agent-harness guard --action commit") || strings.Contains(text, "agent-harness-commit")) {
			legacy = append(legacy, selected)
		}
	}
	installed := map[string]bool{}
	hookStore, err := safeio.Open(location)
	if err == nil {
		defer hookStore.Close()
		for _, name := range []string{"pre-commit", "commit-msg"} {
			raw, readErr := hookStore.ReadFile(name, validationEntryLimit*64)
			if errors.Is(readErr, fs.ErrNotExist) {
				continue
			}
			if readErr != nil {
				a.blocked("Git hook content is unsafe, unreadable or exceeds its bound: " + name)
				continue
			}
			text := string(raw)
			installed[name] = strings.Contains(text, "# Tenetora managed hook") || strings.Contains(text, "tenetora guard --action commit") || strings.Contains(text, "pre-commit") && configured[name]
			if strings.Contains(text, "# Agent Harness managed hook") || strings.Contains(text, ".agent-harness/bin/agent-harness") || strings.Contains(text, "agent-harness guard --action commit") {
				legacy = append(legacy, ".git/hooks/"+name)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		a.blocked("selected Git hook directory is unavailable")
	}
	if len(legacy) > 0 {
		slices.Sort(legacy)
		a.add("legacy-commit-hook-runtime", strings.Join(slices.Compact(legacy), ", "))
	}
	if installed["pre-commit"] && installed["commit-msg"] {
		return
	}
	expected := configured
	if len(configured) == 0 {
		// A local install/decline/defer preference is advisory, not execution
		// authority. Reading it does not adopt a Python verification proof.
		state := a.object(".tenetora/state/commit-hooks.json")
		decision := stringValue(state["decision"])
		if decision == "" {
			decision = "pending"
		}
		switch decision {
		case "decline":
			return
		case "pending", "defer":
			code, message := "commit-hooks-decision-pending", "Tenetora commit hooks are not installed and the local installation decision is pending."
			if decision == "defer" {
				code, message = "commit-hooks-deferred", "Tenetora commit hook installation was deferred and will be offered again."
			}
			a.issue(Issue{"warning", "governance_effectiveness", code, ".tenetora/state/commit-hooks.json", message, "Choose `tenetora hooks --install`, `tenetora hooks --defer`, or `tenetora hooks --decline`; active installation remains available after declining reminders."})
			return
		case "install":
			expected = map[string]bool{"pre-commit": true, "commit-msg": true}
		default:
			expected = map[string]bool{}
		}
	}
	for _, name := range []string{"commit-msg", "pre-commit"} {
		if !expected[name] || installed[name] {
			continue
		}
		a.issue(Issue{"warning", "governance_effectiveness", name + "-hook-not-installed", ".git/hooks/" + name, "Tenetora " + name + " configuration exists, but the local Git hook is not installed.", "Run `tenetora hooks --install` to install both governed hooks, or `tenetora hooks --decline` to disable local reminders without removing the active command."})
	}
}

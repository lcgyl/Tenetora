package githooks

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const templatePrefix = "# Tenetora native hook v1: "

type templateConfig struct {
	Name          string `json:"name"`
	HooksDir      string `json:"hooks_directory"`
	CommonDir     string `json:"git_common_directory"`
	Shared        bool   `json:"shared_external,omitempty"`
	GitCommand    string `json:"git_command"`
	Command       string `json:"command"`
	CommandSHA256 string `json:"command_sha256"`
	Backup        string `json:"backup,omitempty"`
	BackupSHA256  string `json:"backup_sha256,omitempty"`
	BackupExecute bool   `json:"backup_execute,omitempty"`
	BackupMode    uint32 `json:"backup_mode,omitempty"`
}

func quote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }

func parseTemplate(raw []byte) (templateConfig, error) {
	var config templateConfig
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, templatePrefix) {
			continue
		}
		data, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(line, templatePrefix))
		if err != nil || strictjson.Decode(data, &config) != nil {
			return config, errors.New("invalid native Hook metadata")
		}
		if config.Name != "pre-commit" && config.Name != "commit-msg" || !filepath.IsAbs(config.HooksDir) || !config.Shared && !filepath.IsAbs(config.CommonDir) || config.Shared && config.CommonDir != "" || !filepath.IsAbs(config.GitCommand) || !filepath.IsAbs(config.Command) || len(config.CommandSHA256) != 64 {
			return config, errors.New("invalid native Hook identity")
		}
		if config.Backup != "" && (!strings.HasPrefix(config.Backup, ".tenetora-original-") || filepath.Base(config.Backup) != config.Backup || strings.ContainsAny(config.Backup, "\\:\r\n") || len(config.BackupSHA256) != 64) {
			return config, errors.New("invalid native Hook backup locator")
		}
		if config.BackupMode != 0 && !validRetirementBackupMode(config.BackupMode) {
			return config, errors.New("invalid native Hook backup mode")
		}
		return config, nil
	}
	return config, errors.New("native Hook metadata is missing")
}

func (config templateConfig) validateRuntime() error {
	path, err := installregistry.NormalizePath(config.Command, "")
	if err != nil || path != config.Command {
		return errors.New("native Hook runtime path is unsafe")
	}
	store, err := safeio.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer store.Close()
	raw, err := store.ReadFile(filepath.Base(path), 64*1024*1024)
	if err != nil || digest(raw) != config.CommandSHA256 {
		return errors.New("native Hook runtime has changed")
	}
	mode, err := store.EntryKind(filepath.Base(path))
	if err != nil || !mode.IsRegular() {
		return errors.New("native Hook runtime is not a regular executable")
	}
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(filepath.Ext(path), ".exe") {
			return errors.New("native Hook runtime is not a Windows executable")
		}
	} else if mode.Perm()&0111 == 0 {
		return errors.New("native Hook runtime is not executable")
	}
	return nil
}

// selectRuntime never executes a candidate to establish its own identity. An
// explicit development binary must be this process's actual native executable;
// installed binaries come from the existing native installation verifier.
func selectRuntime(options Options) (string, string, error) {
	var selected string
	_, receipt, inspectErr := nativeinstall.Inspect(options.Homes.RuntimeHome)
	if inspectErr == nil {
		binary := "tenetora"
		if runtime.GOOS == "windows" {
			binary = "tenetora.exe"
		}
		selected = filepath.Join(options.Homes.RuntimeHome, "releases", receipt.ReleaseID, "bin", binary)
	}
	if options.CLICommand != "" {
		if !filepath.IsAbs(options.CLICommand) {
			return "", "", errors.New("--cli-command must select this native executable or a verified native installation; PATH commands are not execution authority")
		}
		candidate, err := filepath.EvalSymlinks(options.CLICommand)
		if err != nil {
			return "", "", err
		}
		self, err := os.Executable()
		if err != nil {
			return "", "", err
		}
		self, err = filepath.EvalSymlinks(self)
		if err != nil || candidate != self && candidate != selected {
			return "", "", errors.New("--cli-command does not select this running native executable or the verified native runtime")
		}
		selected = candidate
	}
	if selected == "" {
		return "", "", errors.New("a verified native runtime installation is required; --cli-command may explicitly select the running native executable")
	}
	selected, err := installregistry.NormalizePath(selected, options.Homes.UserHome)
	if err != nil {
		return "", "", err
	}
	store, err := safeio.Open(filepath.Dir(selected))
	if err != nil {
		return "", "", err
	}
	defer store.Close()
	raw, err := store.ReadFile(filepath.Base(selected), 64*1024*1024)
	if err != nil {
		return "", "", err
	}
	config := templateConfig{Command: selected, CommandSHA256: digest(raw)}
	if err := config.validateRuntime(); err != nil {
		return "", "", err
	}
	return selected, config.CommandSHA256, nil
}

func selectGit() (string, error) {
	command, err := exec.LookPath("git")
	if err != nil {
		return "", err
	}
	return filepath.Abs(command)
}

// The fixed OS utilities check the chosen immutable native version before
// invoking it. The hash check and exec are separate OS operations; this does
// not claim atomic execution against a same-user binary replacement.
func template(config templateConfig) []byte {
	raw, _ := json.Marshal(config)
	lines := []string{
		"#!/bin/sh", "set -u", marker,
		"# This local hook is managed by Tenetora and is not tracked by Git.",
		templatePrefix + base64.RawStdEncoding.EncodeToString(raw),
		"# Tenetora original hook: " + config.Backup,
		"GIT_COMMAND=" + quote(filepath.ToSlash(config.GitCommand)),
		"NATIVE_COMMAND=" + quote(filepath.ToSlash(config.Command)),
		"HOOK_DIRECTORY=" + quote(filepath.ToSlash(config.HooksDir)),
		"fail() { printf '%s\\n' \"Tenetora Git Hook: $*\" >&2; exit 1; }",
		"hash_file() {",
		"  if [ -x /usr/bin/sha256sum ]; then /usr/bin/sha256sum \"$1\";",
		"  elif [ -x /bin/sha256sum ]; then /bin/sha256sum \"$1\";",
		"  elif [ -x /usr/bin/shasum ]; then /usr/bin/shasum -a 256 \"$1\";",
		"  else return 1; fi",
		"}",
		"[ -f \"$NATIVE_COMMAND\" ] && [ ! -L \"$NATIVE_COMMAND\" ] && [ -x \"$NATIVE_COMMAND\" ] || fail 'native runtime is unavailable'",
		"NATIVE_HASH=$(hash_file \"$NATIVE_COMMAND\") || fail 'native runtime integrity is unavailable'",
		"NATIVE_HASH=${NATIVE_HASH%% *}",
		"[ \"$NATIVE_HASH\" = " + quote(config.CommandSHA256) + " ] || fail 'native runtime changed; reinstall hooks'",
		"PROJECT_ROOT=$(\"$GIT_COMMAND\" rev-parse --show-toplevel) || fail 'Git worktree is unavailable'",
	}
	if config.Shared {
		pwd := "pwd -P"
		if runtime.GOOS == "windows" {
			pwd = "pwd -W"
		}
		lines = append(lines,
			"EFFECTIVE_HOOKS=$(\"$GIT_COMMAND\" rev-parse --path-format=absolute --git-path hooks) || fail 'effective Git Hook directory is unavailable'",
			"[ -d \"$EFFECTIVE_HOOKS\" ] && [ ! -L \"$EFFECTIVE_HOOKS\" ] || fail 'effective Git Hook directory is unsafe'",
			"EFFECTIVE_HOOKS=$(CDPATH= cd -P \"$EFFECTIVE_HOOKS\" && "+pwd+") || fail 'effective Git Hook directory is unavailable'",
			"[ \"$EFFECTIVE_HOOKS\" = \"$HOOK_DIRECTORY\" ] || fail 'Hook does not match this caller configuration'")
	} else {
		lines = append(lines,
			"COMMON_DIRECTORY=$(\"$GIT_COMMAND\" rev-parse --path-format=absolute --git-common-dir) || fail 'Git common directory is unavailable'",
			"[ \"$COMMON_DIRECTORY\" = "+quote(filepath.ToSlash(config.CommonDir))+" ] || fail 'Hook belongs to another Git repository'")
	}
	lines = append(lines, "run_tenetora() { \"$NATIVE_COMMAND\" \"$@\"; }", "set -- guard --action commit --path \"$PROJECT_ROOT\" --git-path \"$PROJECT_ROOT\" --operation commit \"$@\"")
	// GIT_INDEX_FILE is Git's actual hook index, including commit -a/pathspec
	// temporary indexes. The native guard validates this explicit selection.
	index := "if [ -n \"${GIT_INDEX_FILE-}\" ]; then set -- \"$@\" --git-index-file \"$GIT_INDEX_FILE\"; fi"
	if config.Name == "commit-msg" {
		lines = lines[:len(lines)-1]
		lines = append(lines, "[ \"$#\" -ge 1 ] || fail 'commit message file is missing'", "MESSAGE_FILE=$1", "shift", "set -- guard --action commit --path \"$PROJECT_ROOT\" --git-path \"$PROJECT_ROOT\" --operation commit --commit-message-file \"$MESSAGE_FILE\" --require-message", index, "run_tenetora \"$@\" || exit $?", "set -- \"$MESSAGE_FILE\"")
	} else {
		lines = append(lines, index, "run_tenetora \"$@\" || exit $?", "set --")
	}
	if config.Backup != "" && config.BackupExecute {
		executableCheck := " && [ -x \"$ORIGINAL_HOOK\" ]"
		invoke := "exec \"$ORIGINAL_HOOK\" \"$@\""
		if runtime.GOOS == "windows" {
			executableCheck = ""
			invoke = "if [ -x \"$ORIGINAL_HOOK\" ]; then exec \"$ORIGINAL_HOOK\" \"$@\"; fi"
		}
		lines = append(lines,
			"ORIGINAL_HOOK=\"$HOOK_DIRECTORY/"+config.Backup+"\"",
			"[ -f \"$ORIGINAL_HOOK\" ] && [ ! -L \"$ORIGINAL_HOOK\" ]"+executableCheck+" || fail 'original hook backup is unavailable'",
			"ORIGINAL_HASH=$(hash_file \"$ORIGINAL_HOOK\") || fail 'original hook integrity is unavailable'",
			"ORIGINAL_HASH=${ORIGINAL_HASH%% *}",
			"[ \"$ORIGINAL_HASH\" = "+quote(config.BackupSHA256)+" ] || fail 'original hook backup changed'",
			invoke)
	}
	return []byte(strings.Join(append(lines, "exit 0"), "\n") + "\n")
}

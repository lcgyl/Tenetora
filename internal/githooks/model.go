// Package githooks owns project-local Git Hook decisions and native launchers.
// Preferences and status never grant execution or Git operation authorization.
package githooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const StatePath = ".tenetora/state/commit-hooks.json"
const operationPath = ".tenetora/state/commit-hooks-operation.json"
const maxHookBytes = 64 * 1024
const marker = "# Tenetora managed hook"

var hookNames = []string{"pre-commit", "commit-msg"}

type Options struct {
	Root         string
	Homes        installregistry.Homes
	Environment  map[string]string
	CLICommand   string
	Now          time.Time
	SharedIgnore bool
	// probe is an in-process fault-injection seam. No environment input enables it.
	probe         func(string) error
	fence         func(context.Context) error
	commonSHA     string
	machineBefore *safeio.PublicationProof
}

type Hook struct {
	Path            string `json:"path"`
	Exists          bool   `json:"exists"`
	Managed         bool   `json:"managed"`
	Configured      bool   `json:"configured"`
	Active          bool   `json:"active"`
	Executable      bool   `json:"executable"`
	BackupPreserved bool   `json:"backup_preserved"`
}

type Git struct {
	Available bool   `json:"available"`
	HooksDir  string `json:"hooks_dir,omitempty"`
	Scope     string `json:"scope"`
	Shared    bool   `json:"shared"`
}

type Result struct {
	Version               int             `json:"version"`
	Path                  string          `json:"path"`
	Status                string          `json:"status"`
	Git                   Git             `json:"git"`
	Decision              string          `json:"decision"`
	Installed             bool            `json:"installed"`
	State                 json.RawMessage `json:"state"`
	Hooks                 map[string]Hook `json:"hooks"`
	Recommendations       []string        `json:"recommendations"`
	AuthorizationEligible bool            `json:"authorization_eligible"`
	OperationCommitted    bool            `json:"operation_committed"`
	RecoveryRequired      bool            `json:"recovery_required"`
	RecoveryStatus        string          `json:"recovery_status,omitempty"`
	Problems              []string        `json:"problems"`
	commandHint           string
}

type locator struct {
	Kind             string `json:"kind"`
	SHA256           string `json:"sha256,omitempty"`
	ExecutableSHA256 string `json:"executable_sha256,omitempty"`
}
type preference struct {
	Version         int             `json:"version"`
	Decision        string          `json:"decision"`
	UpdatedAt       string          `json:"updated_at"`
	Scope           string          `json:"scope"`
	InstallStrategy string          `json:"install_strategy"`
	CLILocator      *locator        `json:"cli_locator,omitempty"`
	Hooks           map[string]Hook `json:"hooks,omitempty"`
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func queryOptions(options Options) environmentstatus.Options {
	return environmentstatus.Options{Root: options.Root, Homes: options.Homes, Tools: []string{"agents"}, Scope: "project", Now: options.Now, Environment: options.Environment}
}

// Status shares the existing environment collector's effective-hooks selection.
// Exact producer bytes, command identity and executable mode establish configured
// installation; neither a marker nor a user preference does so on its own.
func Status(ctx context.Context, options Options) (Result, error) {
	if options.Now.IsZero() {
		options.Now = time.Now().UTC()
	}
	report, err := environmentstatus.Collect(ctx, queryOptions(options))
	if err != nil {
		return Result{}, err
	}
	options.Root = report.Root
	return StatusFromSnapshot(ctx, options, report.CommitHook)
}

// StatusFromSnapshot refines the same readonly environment observation without
// recollecting host/platform state. It supplies installation facts only.
func StatusFromSnapshot(ctx context.Context, options Options, snapshot environmentstatus.CommitHookSnapshot) (Result, error) {
	result := Result{Version: 1, Path: options.Root, Status: "pass", Decision: snapshot.Decision, Hooks: map[string]Hook{}, Problems: []string{}}
	result.Git = Git{Available: snapshot.Directory != "", HooksDir: snapshot.Directory}
	store, err := safeio.Open(result.Path)
	if err != nil {
		return result, err
	}
	defer store.Close()
	var state preference
	var operation *operationJournal
	raw, stateErr := store.ReadFile(StatePath, maxHookBytes)
	if stateErr == nil && strictjson.Decode(raw, &state) == nil && slices.Contains([]string{"pending", "defer", "decline", "install"}, state.Decision) {
		result.State = append([]byte{}, raw...)
	} else if stateErr == nil || !errors.Is(stateErr, os.ErrNotExist) {
		result.Problems = append(result.Problems, "commit-hook-preference-invalid")
	}
	if raw, err := store.ReadFile(operationPath, 1024*1024); err == nil {
		journal, validationErr := decodeJournal(raw, store.Fingerprint())
		if validationErr == nil {
			operation = &journal
		}
		if validationErr != nil || journal.Status != "committed" && journal.Status != "rolled-back" {
			result.RecoveryRequired = true
			result.RecoveryStatus = "pending"
			if validationErr != nil {
				result.RecoveryStatus = "invalid"
				result.Problems = append(result.Problems, "commit-hook-operation-invalid")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		result.RecoveryRequired = true
		result.RecoveryStatus = "unavailable"
	}
	if result.Git.Available {
		runtimeIdentities := map[string]bool{}
		git, gitErr := selectGit()
		common, commonErr := "", error(nil)
		if gitErr == nil {
			common, commonErr = gitMetadata(ctx, result.Path, git, "--git-common-dir")
		}
		result.Git.Scope = "project"
		if !within(result.Path, result.Git.HooksDir) {
			result.Git.Scope = "git-common"
			if commonErr != nil || result.Git.HooksDir != filepath.Join(common, "hooks") {
				result.Git.Scope, result.Git.Shared = "shared-external", true
			}
		}
		hooks, openErr := safeio.Open(result.Git.HooksDir)
		if openErr == nil {
			defer hooks.Close()
			if operation != nil && (commonErr != nil || validateJournalStores(*operation, hooks.Fingerprint(), digest([]byte(common)), true) != nil) {
				result.RecoveryRequired = true
				result.RecoveryStatus = "invalid"
				result.Problems = append(result.Problems, "commit-hook-operation-invalid")
			}
			for _, name := range hookNames {
				item := Hook{Path: filepath.Join(result.Git.HooksDir, name)}
				content, readErr := hooks.ReadFile(name, maxHookBytes)
				if readErr == nil {
					mode, modeErr := hooks.EntryKind(name)
					item.Exists = true
					item.Managed = managed(content)
					item.Executable = modeErr == nil && (runtime.GOOS == "windows" || mode.Perm()&0111 != 0)
					if item.Managed {
						config, parseErr := parseTemplate(content)
						identityOptions := options
						identityOptions.CLICommand = config.Command
						runtimePath, runtimeSHA, runtimeErr := selectRuntime(identityOptions)
						ownership := config.Shared && result.Git.Shared || !config.Shared && config.CommonDir == common
						item.Configured = parseErr == nil && config.Name == name && config.HooksDir == result.Git.HooksDir && gitErr == nil && commonErr == nil && config.GitCommand == git && ownership && runtimeErr == nil && runtimePath == config.Command && runtimeSHA == config.CommandSHA256 && string(content) == string(template(config))
						if item.Configured && config.Backup != "" {
							item.BackupPreserved = backupMatches(ctx, hooks, config)
							item.Configured = item.BackupPreserved
						}
					}
					item.Active = item.Configured && item.Executable && !result.RecoveryRequired
					if item.Active {
						config, _ := parseTemplate(content)
						runtimeIdentities[config.Command+"\x00"+config.CommandSHA256] = true
						result.commandHint = config.Command
					}
				} else if !errors.Is(readErr, os.ErrNotExist) {
					result.Problems = append(result.Problems, "commit-hook-source-unsafe")
				}
				result.Hooks[name] = item
			}
		} else if !errors.Is(openErr, os.ErrNotExist) {
			result.Problems = append(result.Problems, "commit-hook-source-unsafe")
		}
		if len(runtimeIdentities) != 1 {
			result.commandHint = ""
		}
	}
	result.Installed = result.commandHint != "" && len(result.Hooks) == 2 && result.Hooks["pre-commit"].Active && result.Hooks["commit-msg"].Active
	result.Recommendations = recommendations(result)
	return result, ctx.Err()
}

func backupMatches(ctx context.Context, hooks *safeio.Store, config templateConfig) bool {
	if runtime.GOOS == "windows" {
		raw, selected, err := hooks.SelectInput(ctx, config.Backup, maxHookBytes, safeio.InputPrivateState)
		if err != nil {
			return false
		}
		return selected.Close() == nil && digest(raw) == config.BackupSHA256
	}
	raw, err := hooks.ReadFile(config.Backup, maxHookBytes)
	mode, modeErr := hooks.EntryKind(config.Backup)
	expectedMode := os.FileMode(0600)
	if config.BackupExecute {
		expectedMode = 0700
	}
	return err == nil && modeErr == nil && mode.Perm() == expectedMode && digest(raw) == config.BackupSHA256
}

func managed(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		if slices.Contains([]string{marker, "# Agent Harness managed hook"}, strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func recommendations(result Result) []string {
	switch {
	case !result.Git.Available:
		return []string{"The project is not a Git worktree, so project commit hooks cannot be installed."}
	case result.RecoveryRequired:
		return []string{"A prior Hook operation needs recovery; run tenetora hooks --install to recover the selected operation."}
	case result.Installed:
		return []string{"Tenetora commit hooks are installed; inspect them with tenetora hooks --status."}
	case result.Decision == "decline":
		return []string{"Future reminders are disabled; run tenetora hooks --install when needed."}
	case result.Decision == "defer":
		return []string{"Installation is deferred; the next init or update will ask again, or run tenetora hooks --install."}
	case result.Decision == "install":
		return []string{"Installation is selected, but local hooks are incomplete; repair them with tenetora hooks --install."}
	default:
		return []string{"Choose install now, defer, or decline future reminders.", "Install now: tenetora hooks --install", "Defer: tenetora hooks --defer", "Decline: tenetora hooks --decline"}
	}
}

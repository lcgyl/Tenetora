package githooks

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const retirementPath = ".tenetora/state/go-v1/commit-hooks-retirement.json"
const retirementFormat = "tenetora-go-git-hook-retirement-v1"

func validRetirementBackupMode(mode uint32) bool {
	perm := fs.FileMode(mode).Perm()
	return perm <= 0777 && perm&0400 != 0
}

type Retirement struct {
	Status           string   `json:"status"`
	Retired          []string `json:"retired"`
	Restored         []string `json:"restored"`
	RecoveryRequired bool     `json:"recovery_required"`
}

type retirementRecord struct {
	Format  string           `json:"format"`
	Project string           `json:"project_sha256"`
	Hooks   string           `json:"hooks_sha256"`
	Home    string           `json:"home_sha256"`
	Entries []retirementHook `json:"hooks"`
	Settled bool             `json:"settled"`
}

type retirementHook struct {
	Name        string                   `json:"name"`
	ID          string                   `json:"native_id"`
	SHA         string                   `json:"sha256"`
	Mode        uint32                   `json:"mode"`
	Backup      string                   `json:"backup,omitempty"`
	BackupSHA   string                   `json:"backup_sha256,omitempty"`
	BackupMode  uint32                   `json:"backup_mode,omitempty"`
	Managed     *safeio.PublicationProof `json:"managed,omitempty"`
	Restoration *safeio.PublicationProof `json:"restoration,omitempty"`
	Captured    bool                     `json:"captured"`
	Finished    bool                     `json:"finished"`
}

func retirementDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return true
}

func retirementCommandBound(command, home string) bool {
	if !filepath.IsAbs(command) {
		return false
	}
	relative, err := filepath.Rel(home, command)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// ReferencesRuntime reports whether exact native hook templates target this
// home. A malformed managed marker leaves the ownership question unresolved.
func ReferencesRuntime(ctx context.Context, status Result, home string) (bool, error) {
	if status.Git.HooksDir == "" {
		return false, nil
	}
	hooks, err := safeio.OpenInput(status.Git.HooksDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer hooks.Close()
	for name, hook := range status.Hooks {
		if !hook.Managed {
			continue
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		raw, err := hooks.ReadFile(name, maxHookBytes)
		if err != nil {
			return false, err
		}
		cfg, err := parseTemplate(raw)
		if err != nil {
			return false, err
		}
		if retirementCommandBound(cfg.Command, home) {
			return true, nil
		}
	}
	return false, ctx.Err()
}

// RuntimeRetirementPending checks the operation record even when the wrapper
// names are absent because a previous process had already captured them.
func RuntimeRetirementPending(ctx context.Context, status Result, home string) (bool, error) {
	if status.Git.HooksDir == "" {
		return false, nil
	}
	project, err := safeio.OpenInput(status.Path)
	if err != nil {
		return false, err
	}
	defer project.Close()
	raw, err := project.ReadFile(retirementPath, maxHookBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var r retirementRecord
	if err := strictjson.Decode(raw, &r); err != nil {
		return false, err
	}
	if r.Home != digest([]byte(home)) {
		return false, nil
	}
	hooks, err := safeio.OpenInput(status.Git.HooksDir)
	if err != nil {
		return false, err
	}
	defer hooks.Close()
	if err := validateRetirement(r, project, hooks, home); err != nil {
		return false, err
	}
	return !r.Settled, ctx.Err()
}

func validateRetirement(record retirementRecord, project, hooks *safeio.Store, home string) error {
	if record.Format != retirementFormat || record.Project != project.Fingerprint() || record.Hooks != hooks.Fingerprint() ||
		record.Home != digest([]byte(home)) || len(record.Entries) == 0 || len(record.Entries) > len(hookNames) {
		return safeio.ErrChanged
	}
	seen := map[string]bool{}
	for _, entry := range record.Entries {
		if seen[entry.Name] || !slices.Contains(hookNames, entry.Name) || entry.ID == "" || !retirementDigest(entry.SHA) ||
			(entry.Mode != 0600 && entry.Mode != 0700 && entry.Mode != 0755) || record.Settled && !entry.Finished || entry.Finished && !entry.Captured ||
			entry.Captured && entry.Managed == nil {
			return safeio.ErrChanged
		}
		seen[entry.Name] = true
		if entry.Backup != "" {
			if safeio.ValidateComponent(entry.Backup) != nil || entry.Backup == entry.Name || !retirementDigest(entry.BackupSHA) ||
				!validRetirementBackupMode(entry.BackupMode) {
				return safeio.ErrChanged
			}
		}
		if p := entry.Managed; p != nil && (p.Root != record.Hooks || p.Path != entry.Name || p.FileID != entry.ID || p.SHA != entry.SHA || p.Mode != entry.Mode) {
			return safeio.ErrChanged
		}
		if p := entry.Restoration; p != nil && (entry.Backup == "" || p.Root != record.Hooks || p.Path != entry.Name || p.SHA != entry.BackupSHA) {
			return safeio.ErrChanged
		}
	}
	return nil
}

func readRetirement(ctx context.Context, project, hooks *safeio.Store, home string) (r retirementRecord, raw []byte, selected *safeio.InputVersion, err error) {
	raw, selected, err = project.SelectInput(ctx, retirementPath, maxHookBytes, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil, nil, nil
	}
	if err != nil {
		return r, nil, nil, err
	}
	if err := strictjson.Decode(raw, &r); err != nil {
		return r, nil, nil, errors.Join(err, selected.Close())
	}
	if err := validateRetirement(r, project, hooks, home); err != nil {
		return r, nil, nil, errors.Join(err, selected.Close())
	}
	return r, raw, selected, nil
}

func writeRetirement(ctx context.Context, project, hooks *safeio.Store, home string, r retirementRecord) error {
	if err := validateRetirement(r, project, hooks, home); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, raw, input, err := readRetirement(ctx, project, hooks, home)
	if err != nil {
		return err
	}
	if input != nil {
		err = errors.Join(project.ReplaceInput(ctx, retirementPath, digest(raw), 0600, input, data, 0600, maxHookBytes), input.Close())
	} else {
		err = project.PublishModeContext(ctx, retirementPath, data, 0600)
	}
	if err != nil {
		return err
	}
	return project.ConfirmFileDurable(ctx, retirementPath, digest(data), maxHookBytes)
}

func prepareHookRetirement(ctx context.Context, project, hooks *safeio.Store, options Options, status Result) (retirementRecord, error) {
	record := retirementRecord{Format: retirementFormat, Project: project.Fingerprint(), Hooks: hooks.Fingerprint(), Home: digest([]byte(options.Homes.RuntimeHome))}
	for _, name := range hookNames {
		hook := status.Hooks[name]
		if !hook.Managed {
			continue
		}
		raw, selected, err := hooks.SelectInput(ctx, name, maxHookBytes, safeio.InputAuthored)
		if err != nil {
			return record, err
		}
		cfg, parseErr := parseTemplate(raw)
		facts, factsErr := selected.Facts()
		if err := errors.Join(factsErr, selected.Close()); err != nil {
			return record, err
		}
		if parseErr != nil {
			return record, errors.New("unverified managed Git Hook requires review before uninstall")
		}
		if !retirementCommandBound(cfg.Command, options.Homes.RuntimeHome) {
			continue
		}
		if !hook.Configured || string(raw) != string(template(cfg)) {
			return record, errors.New("modified managed Git Hook requires review before uninstall")
		}
		mode := facts.Mode.Perm()
		if runtime.GOOS == "windows" {
			mode = 0600
		}
		item := retirementHook{Name: name, ID: facts.NativeID, SHA: facts.SHA256, Mode: uint32(mode), Backup: cfg.Backup, BackupSHA: cfg.BackupSHA256}
		if item.Backup != "" {
			backupMode := fs.FileMode(cfg.BackupMode)
			if backupMode == 0 {
				var modeErr error
				backupMode, modeErr = hooks.EntryKind(item.Backup)
				if modeErr != nil {
					return record, errors.Join(safeio.ErrChanged, modeErr)
				}
			}
			if !validRetirementBackupMode(uint32(backupMode.Perm())) {
				return record, safeio.ErrChanged
			}
			item.BackupMode = uint32(backupMode.Perm())
		}
		record.Entries = append(record.Entries, item)
	}
	if len(record.Entries) == 0 {
		return record, nil
	}
	return record, validateRetirement(record, project, hooks, options.Homes.RuntimeHome)
}

func retireManagedHook(ctx context.Context, hooks *safeio.Store, owner *safeio.MetadataVersion, item *retirementHook, save func() error) error {
	if item.Finished {
		if item.Restoration != nil {
			return hooks.CleanupPublication(ctx, *item.Restoration)
		}
		return nil
	}
	if !item.Captured {
		if _, err := hooks.EntryMode(ctx, item.Name); err == nil {
			_, selected, err := hooks.SelectInput(ctx, item.Name, maxHookBytes, safeio.InputAuthored)
			if err != nil {
				return err
			}
			facts, err := selected.Facts()
			if err != nil || facts.SHA256 != item.SHA || facts.NativeID != item.ID {
				return errors.Join(safeio.ErrChanged, err, selected.Close())
			}
			_, err = hooks.EnsureJournaledInputAnchor(ctx, item.Name, item.SHA, fs.FileMode(item.Mode), selected, item.Managed, func(p safeio.PublicationProof) error {
				item.Managed = &p
				return save()
			})
			if err := errors.Join(err, selected.Close()); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) || item.Managed == nil {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := hooks.CaptureAuthoredJournaledPublication(ctx, *item.Managed, maxHookBytes, owner); err != nil {
			return err
		}
		item.Captured = true
		if err := save(); err != nil {
			return err
		}
	}

	if item.Backup != "" {
		data, err := hooks.ReadFile(item.Backup, maxHookBytes)
		mode, modeErr := hooks.EntryKind(item.Backup)
		if err != nil || modeErr != nil || digest(data) != item.BackupSHA ||
			(runtime.GOOS != "windows" && mode.Perm() != 0600 && mode.Perm() != 0700) {
			return errors.Join(safeio.ErrChanged, err, modeErr)
		}
		_, err = hooks.EntryMode(ctx, item.Name)
		if errors.Is(err, fs.ErrNotExist) {
			mode := fs.FileMode(item.BackupMode)
			if runtime.GOOS == "windows" {
				mode = 0600
			}
			if err := hooks.PublishModeContext(ctx, item.Name, data, mode, func(p safeio.PublicationProof) error {
				item.Restoration = &p
				return save()
			}); err != nil {
				return err
			}
		} else if err != nil || item.Restoration == nil {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := hooks.CheckPublication(ctx, *item.Restoration); err != nil {
			return err
		}
	} else if _, err := hooks.EntryMode(ctx, item.Name); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err := hooks.CleanupPublication(ctx, *item.Managed); err != nil {
		return err
	}
	item.Finished = true
	if err := save(); err != nil {
		return err
	}
	if item.Restoration != nil {
		return hooks.CleanupPublication(ctx, *item.Restoration)
	}
	return nil
}

// Retire detaches the selected home's verified Git Hook wrappers. This keeps
// independent Hook backups and restores their contents at the effective path.
func Retire(ctx context.Context, options Options) (result Retirement, returned error) {
	result = Retirement{Status: "absent", Retired: []string{}, Restored: []string{}}
	if options.Now.IsZero() {
		options.Now = time.Now().UTC()
	}
	status, err := Status(ctx, options)
	if err != nil || status.Git.HooksDir == "" {
		return result, err
	}
	if status.RecoveryRequired {
		return result, errors.New("an installation Hook operation requires recovery before detachment")
	}
	project, err := safeio.Open(status.Path)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, project.Close()) }()
	if _, err := project.EntryKind(".tenetora"); errors.Is(err, fs.ErrNotExist) {
		return result, nil
	} else if err != nil {
		return result, err
	}
	lock, err := project.LockExistingNative(ctx, ".tenetora/state/.commit-hooks.lock")
	if errors.Is(err, fs.ErrNotExist) {
		for _, hook := range status.Hooks {
			if hook.Managed {
				return result, errors.New("the original managed Hook lock is unavailable")
			}
		}
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, lock.Close()) }()
	hooks, err := safeio.Open(status.Git.HooksDir)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, hooks.Close()) }()
	owner, err := hooks.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, owner.Close()) }()
	if _, err := project.RecoverFixed(ctx, retirementPath); err != nil {
		return result, err
	}
	record, _, input, err := readRetirement(ctx, project, hooks, options.Homes.RuntimeHome)
	if input != nil {
		err = errors.Join(err, input.Close())
	}
	if err != nil {
		return result, err
	}
	if record.Format == "" || record.Settled {
		fresh, err := Status(ctx, options)
		if err != nil || fresh.RecoveryRequired || fresh.Git.HooksDir != hooks.Path() {
			return result, errors.Join(safeio.ErrChanged, err)
		}
		record, err = prepareHookRetirement(ctx, project, hooks, options, fresh)
		if err != nil || len(record.Entries) == 0 {
			return result, err
		}
	}
	result.Status, result.RecoveryRequired = "pending", true
	save := func() error {
		if err := lock.Check(ctx); err != nil {
			return err
		}
		return writeRetirement(ctx, project, hooks, options.Homes.RuntimeHome, record)
	}
	if err := save(); err != nil {
		return result, err
	}
	for index := range record.Entries {
		entry := &record.Entries[index]
		if err := retireManagedHook(ctx, hooks, owner, entry, save); err != nil {
			return result, err
		}
		if entry.Backup != "" {
			result.Restored = append(result.Restored, entry.Name)
		} else {
			result.Retired = append(result.Retired, entry.Name)
		}
	}
	record.Settled = true
	if err := save(); err != nil {
		return result, err
	}
	result.Status, result.RecoveryRequired = "retired", false
	return result, nil
}

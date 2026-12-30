package githooks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type operationEntry struct {
	Store    string                   `json:"store"`
	Path     string                   `json:"path"`
	Previous *safeio.PublicationProof `json:"previous,omitempty"`
	Current  *safeio.PublicationProof `json:"current,omitempty"`
	Removal  *safeio.RemovalProof     `json:"removal,omitempty"`
}
type operationJournal struct {
	Format            string                   `json:"format"`
	Root              string                   `json:"root_sha256"`
	HooksRoot         string                   `json:"hooks_root_sha256"`
	CommonSHA         string                   `json:"git_common_sha256,omitempty"`
	MachineBefore     *safeio.PublicationProof `json:"machine_before,omitempty"`
	Converged         bool                     `json:"converged,omitempty"`
	Status            string                   `json:"status"`
	Entries           []operationEntry         `json:"entries"`
	selection         *selectedFile
	probe             func(string) error
	lastSaveCommitted bool
}

type selectedFile struct {
	store        *safeio.Store
	key          string
	path         string
	input        *safeio.InputVersion
	content      []byte
	mode         fs.FileMode
	output       []byte
	newMode      fs.FileMode
	dependencies []*selectedFile
	rootInfo     fs.FileInfo
	limit        int64
}

func (file *selectedFile) wrapperMode() fs.FileMode {
	if runtime.GOOS != "windows" {
		return 0755
	}
	if file.input != nil {
		return file.mode
	}
	return 0600
}

func selectFile(store *safeio.Store, key, path string) (*selectedFile, error) {
	return selectFileLimit(store, key, path, maxHookBytes)
}

func selectFileLimit(store *safeio.Store, key, path string, limit int64) (*selectedFile, error) {
	value := &selectedFile{store: store, key: key, path: path, limit: limit}
	var rootErr error
	value.rootInfo, rootErr = store.RootInfo()
	if rootErr != nil {
		return nil, rootErr
	}
	purpose := safeio.InputAuthored
	if path == operationPath {
		purpose = safeio.InputPrivateState
	}
	raw, input, err := store.SelectInput(context.Background(), path, limit, purpose)
	if errors.Is(err, fs.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return nil, errors.Join(errors.New("Git Hook operation target is not an approved file"), err)
	}
	facts, err := input.Facts()
	if err != nil {
		return nil, errors.Join(err, input.Close())
	}
	value.input, value.content, value.mode = input, raw, facts.Mode.Perm()
	if purpose == safeio.InputPrivateState {
		value.mode = 0600
	}
	return value, nil
}

func checkRoot(store *safeio.Store) error {
	path, err := installregistry.NormalizePath(store.Path(), "")
	if err != nil || path != store.Path() {
		return safeio.ErrChanged
	}
	opened, err := store.RootInfo()
	current, currentErr := os.Lstat(path)
	if err != nil || currentErr != nil || !os.SameFile(opened, current) || opened.Mode() != current.Mode() {
		return safeio.ErrChanged
	}
	return nil
}

func (file *selectedFile) close() {
	if file.input != nil {
		file.input.Close()
	}
	for _, dependency := range file.dependencies {
		dependency.close()
	}
}

func (file *selectedFile) check() error {
	for _, dependency := range file.dependencies {
		if err := dependency.check(); err != nil {
			return err
		}
	}
	if err := checkRoot(file.store); err != nil {
		return err
	}
	rootInfo, rootErr := file.store.RootInfo()
	if rootErr != nil || !os.SameFile(file.rootInfo, rootInfo) || file.rootInfo.Mode() != rootInfo.Mode() {
		return safeio.ErrChanged
	}
	if file.input == nil {
		if _, err := file.store.EntryKind(file.path); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return safeio.ErrChanged
	}
	return file.input.Check(context.Background(), file.store, file.path)
}

func saveJournal(project *safeio.Store, journal *operationJournal) error {
	// This fact belongs only to this write attempt, never an earlier document
	// selected from disk or another transaction that happened to be committed.
	journal.lastSaveCommitted = false
	if err := validateJournal(*journal, project.Fingerprint()); err != nil {
		return err
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if err := checkRoot(project); err != nil {
		return err
	}
	if journal.selection == nil {
		journal.selection, err = selectFile(project, "project", operationPath)
		if err != nil {
			return err
		}
		if journal.selection.input != nil {
			if _, err := decodeJournal(journal.selection.content, project.Fingerprint()); err != nil {
				return errors.New("foreign Hook operation metadata preserved")
			}
		}
	}
	selected := journal.selection
	if err := selected.check(); err != nil {
		return err
	}
	raw = append(raw, '\n')
	if selected.input == nil {
		err = project.PublishModeContext(context.Background(), operationPath, raw, 0600)
	} else {
		err = project.ReplaceInput(context.Background(), operationPath, digest(selected.content), selected.mode,
			selected.input, raw, 0600, selected.limit)
	}
	if err == nil {
		journal.lastSaveCommitted = true
	} else if outcome, known := safeio.FixedOutcomeFromError(err); known && outcome.Target == operationPath && outcome.Committed {
		journal.lastSaveCommitted = true
	}
	if err != nil {
		return err
	}
	if journal.probe != nil {
		if err := journal.probe("journal-published-" + journal.Status); err != nil {
			return err
		}
	}
	selected.close()
	journal.selection, err = selectFile(project, "project", operationPath)
	return err
}

func rollback(ctx context.Context, project, hooks *safeio.Store, journal *operationJournal) error {
	if checkRoot(project) != nil || hooks != nil && checkRoot(hooks) != nil {
		return safeio.ErrChanged
	}
	for index := len(journal.Entries) - 1; index >= 0; index-- {
		entry := journal.Entries[index]
		store := project
		if entry.Store == "hooks" {
			store = hooks
		}
		if store == nil || entry.Store != "project" && entry.Store != "hooks" {
			return errors.New("Hook operation recovery root is unavailable")
		}
		if journal.MachineBefore != nil {
			if entry.Removal != nil {
				if err := store.RecoverRemovalProof(ctx, *entry.Removal); err != nil {
					return err
				}
			}
			if entry.Previous != nil && entry.Current != nil {
				if _, err := store.RecoverFixedPublication(ctx, *entry.Previous, *entry.Current); err != nil {
					if _, reverseErr := store.RecoverFixedPublication(ctx, *entry.Current, *entry.Previous); reverseErr != nil {
						return errors.Join(err, reverseErr)
					}
				}
			}
		}
		if entry.Current != nil {
			if err := store.CheckPublication(ctx, *entry.Current); err != nil {
				// The publication callback precedes the actual publication. A
				// failed pre-publication write may still leave the prior input.
				if entry.Previous != nil {
					if store.CheckPublication(ctx, *entry.Previous) != nil {
						return err
					}
				} else if _, absentErr := store.EntryKind(entry.Path); !errors.Is(absentErr, fs.ErrNotExist) {
					return err
				}
			} else if entry.Previous != nil {
				if err := store.RestorePreviousPublication(ctx, *entry.Previous, entry.Current); err != nil {
					return err
				}
			} else {
				if err := store.RemovePublishedWithProof(ctx, *entry.Current, maxHookBytes, func(proof safeio.RemovalProof) error {
					if journal.MachineBefore != nil {
						journal.Entries[index].Removal = &proof
					}
					return saveJournal(project, journal)
				}); err != nil {
					return err
				}
			}
		}
	}
	journal.Status = "rolled-back"
	if err := saveJournal(project, journal); err != nil {
		return err
	}
	return cleanup(ctx, project, hooks, *journal)
}

func cleanup(ctx context.Context, project, hooks *safeio.Store, journal operationJournal) error {
	for _, entry := range journal.Entries {
		store := project
		if entry.Store == "hooks" {
			store = hooks
		}
		if store == nil {
			return errors.New("Hook cleanup root is unavailable")
		}
		for _, proof := range []*safeio.PublicationProof{entry.Previous, entry.Current} {
			if proof != nil {
				if err := store.CleanupPublication(ctx, *proof); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func recoverOperation(ctx context.Context, project, hooks *safeio.Store, commonSHA string) error {
	if _, err := project.RecoverFixed(ctx, operationPath); err != nil {
		return err
	}
	selected, err := selectFile(project, "project", operationPath)
	if err == nil && selected.input == nil {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		if selected != nil {
			selected.close()
		}
	}()
	journal, err := decodeJournal(selected.content, project.Fingerprint())
	if err != nil {
		return err
	}
	if journal.MachineBefore != nil && journal.Status != "rolled-back" {
		return errors.New("Hook convergence requires the original machine upgrade")
	}
	if hooks != nil {
		if err := validateJournalStores(journal, hooks.Fingerprint(), commonSHA, false); err != nil {
			return err
		}
	} else if journal.Status == "applying" && journal.HooksRoot != "" {
		return errors.New("pending Hook operation requires its selected Hook store; preserved")
	}
	if journal.Status == "committed" || journal.Status == "rolled-back" {
		if journal.HooksRoot != "" && (hooks == nil || journal.HooksRoot != hooks.Fingerprint()) {
			return nil
		}
		return cleanup(ctx, project, hooks, journal)
	}
	if journal.HooksRoot != "" && (hooks == nil || journal.HooksRoot != hooks.Fingerprint()) {
		return errors.New("pending Hook operation belongs to another selected directory; preserved for recovery")
	}
	if journal.CommonSHA != commonSHA {
		return errors.New("pending Hook operation Git common ownership changed; preserved")
	}
	journal.selection = selected
	for _, entry := range journal.Entries {
		store := project
		if entry.Store == "hooks" {
			store = hooks
		}
		if _, err := store.RecoverFixed(ctx, entry.Path); err != nil {
			return err
		}
	}
	defer func() {
		if journal.selection != nil {
			journal.selection.close()
		}
	}()
	if journal.Status != "applying" {
		return errors.New("unknown Hook operation state; preserved")
	}
	return rollback(ctx, project, hooks, &journal)
}

func applyFiles(ctx context.Context, options Options, project, hooks *safeio.Store, files []*selectedFile) (bool, error) {
	journal := operationJournal{Format: "tenetora-go-git-hooks-operation-v1", Root: project.Fingerprint(), CommonSHA: options.commonSHA, Status: "applying", Entries: []operationEntry{}, probe: options.probe}
	if options.machineBefore != nil {
		journal.MachineBefore, journal.Converged = options.machineBefore, true
	}
	defer func() {
		if journal.selection != nil {
			journal.selection.close()
		}
	}()
	if hooks != nil {
		journal.HooksRoot = hooks.Fingerprint()
	}
	for _, file := range files {
		if err := file.check(); err != nil {
			return false, err
		}
	}
	if err := saveJournal(project, &journal); err != nil {
		return false, err
	}
	apply := func() error {
		for _, file := range files {
			if options.probe != nil {
				if err := options.probe("before-" + file.path); err != nil {
					return err
				}
			}
			if options.fence != nil {
				if err := options.fence(ctx); err != nil {
					return err
				}
			}
			if err := file.check(); err != nil {
				return err
			}
			entry := operationEntry{Store: file.key, Path: file.path}
			if file.input != nil {
				proof, err := file.store.AnchorInput(ctx, file.path, digest(file.content), file.mode, file.input)
				if err != nil {
					return err
				}
				entry.Previous = &proof
			}
			journal.Entries = append(journal.Entries, entry)
			if err := saveJournal(project, &journal); err != nil {
				return err
			}
			authorize := func(proof safeio.PublicationProof) error {
				if options.fence != nil {
					if err := options.fence(ctx); err != nil {
						return err
					}
				}
				if err := checkRoot(project); err != nil {
					return err
				}
				if err := file.check(); err != nil {
					return err
				}
				journal.Entries[len(journal.Entries)-1].Current = &proof
				err := saveJournal(project, &journal)
				if journal.MachineBefore != nil && err != nil && journal.lastSaveCommitted {
					return safeio.RetainIssuedPublication(proof, err)
				}
				return err
			}
			var err error
			if file.input == nil {
				err = file.store.PublishModeContext(ctx, file.path, file.output, file.newMode, authorize)
			} else {
				err = file.store.ReplaceInput(ctx, file.path, digest(file.content), file.mode, file.input,
					file.output, file.newMode, file.limit, authorize)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := apply(); err != nil {
		if journal.MachineBefore != nil {
			return false, err
		}
		recoveryErr := rollback(context.WithoutCancel(ctx), project, hooks, &journal)
		if recoveryErr != nil {
			return false, errors.Join(err, fmt.Errorf("Hook recovery required; all selected versions retained: %w", recoveryErr))
		}
		return false, err
	}
	for _, entry := range journal.Entries {
		store := project
		if entry.Store == "hooks" {
			store = hooks
		}
		if checkRoot(store) != nil || entry.Current == nil || store.CheckPublication(ctx, *entry.Current) != nil {
			return false, errors.New("Hook terminal publication changed; recovery required")
		}
	}
	for _, file := range files {
		for _, dependency := range file.dependencies {
			if err := dependency.check(); err != nil {
				return false, err
			}
		}
	}
	if options.fence != nil {
		if err := options.fence(ctx); err != nil {
			return false, err
		}
	}
	journal.Status = "committed"
	if err := saveJournal(project, &journal); err != nil {
		return journal.lastSaveCommitted, err
	}
	if journal.MachineBefore != nil {
		return true, nil
	}
	if err := cleanup(context.WithoutCancel(ctx), project, hooks, journal); err != nil {
		return true, err
	}
	return true, nil
}

func gitMetadata(ctx context.Context, root, git, option string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, git, "--no-replace-objects", "--no-optional-locks", "-C", root, "-c", "core.fsmonitor=false", "rev-parse", "--path-format=absolute", option)
	command.Env = source.OfflineGitEnv(source.RepositoryEnv())
	raw, err := command.Output()
	if err != nil || len(raw) > maxHookBytes {
		return "", errors.New("Git repository ownership is unavailable")
	}
	return installregistry.NormalizePath(strings.TrimSuffix(string(raw), "\n"), "")
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hookStore(ctx context.Context, project *safeio.Store, directory, common string) (*safeio.Store, error) {
	// The caller's explicit --install selects the current effective directory.
	// Shared targets retain unrelated files and use a directory-scoped lock;
	// selection never grants authority over the rest of an external tree.
	owner, relative := project, ""
	if within(project.Path(), directory) {
		relative, _ = filepath.Rel(project.Path(), directory)
	} else if directory == filepath.Join(common, "hooks") {
		var err error
		owner, err = safeio.Open(common)
		if err != nil {
			return nil, err
		}
		defer owner.Close()
		relative = "hooks"
	} else {
		var err error
		owner, err = safeio.Open(filepath.Dir(directory))
		if err != nil {
			return nil, errors.New("external selected Hook directory parent is unavailable")
		}
		defer owner.Close()
		relative = filepath.Base(directory)
	}
	if err := checkRoot(owner); err != nil {
		return nil, err
	}
	if relative != "." {
		if err := owner.EnsureDirectory(ctx, filepath.ToSlash(relative)); err != nil {
			return nil, err
		}
	}
	store, err := safeio.Open(directory)
	if err != nil {
		return nil, err
	}
	return store, checkRoot(store)
}

func nonce() (string, error) {
	var value [16]byte
	_, err := rand.Read(value[:])
	return hex.EncodeToString(value[:]), err
}

// The legacy wrapper may refer only to its conventional original backup in
// this effective Hook directory. An arbitrary path in an old marker is not a
// grant to read, replace or execute a foreign resource.
func legacyOriginal(raw []byte, directory, name string) (string, error) {
	for _, line := range strings.Split(string(raw), "\n") {
		for _, prefix := range []string{"# Tenetora original hook: ", "# Agent Harness original hook: "} {
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			value := strings.TrimSpace(strings.TrimPrefix(line, prefix))
			if value == "" {
				return "", nil
			}
			if filepath.IsAbs(value) {
				if filepath.Dir(value) != directory {
					return "", errors.New("legacy original Hook is outside the effective directory; preserved for explicit review")
				}
				value = filepath.Base(value)
			}
			if filepath.Base(value) != value || strings.ContainsAny(value, "\\:\r\n") || !strings.HasPrefix(value, name+".tenetora-original") && !strings.HasPrefix(value, name+".agent-harness-original") && !strings.HasPrefix(value, ".tenetora-original-") {
				return "", errors.New("legacy original Hook locator is not an owned conventional backup")
			}
			return value, nil
		}
	}
	return "", nil
}

// Apply records an ordinary decision or installs both native Git hooks.
// Callers resolve an interactive ensure decision before entering this function.
func Apply(ctx context.Context, action string, options Options) (Result, error) {
	if options.Now.IsZero() {
		options.Now = time.Now().UTC()
	}
	result, err := Status(ctx, options)
	if err != nil {
		return result, err
	}
	if action == "status" {
		return result, nil
	}
	if result.RecoveryStatus == "invalid" && action != "install" {
		return result, errors.New("invalid Hook operation metadata requires inspection; current preferences and sources preserved")
	}
	if action == "ensure" {
		if result.Installed {
			action = "install"
			if options.CLICommand == "" {
				options.CLICommand = result.commandHint
			}
		} else {
			action = result.Decision
			if action != "install" && action != "decline" && action != "defer" {
				action = "pending"
			}
		}
	}
	if action != "install" && action != "defer" && action != "decline" && action != "pending" {
		return result, errors.New("unsupported Hook action")
	}
	project, err := safeio.Open(result.Path)
	if err != nil {
		return result, err
	}
	defer project.Close()
	if kind, err := project.EntryKind(".tenetora"); err != nil || !kind.IsDir() {
		return result, errors.New("the project has no ordinary .tenetora directory")
	}
	if err := checkRoot(project); err != nil {
		return result, err
	}
	lock, err := project.Lock(ctx, ".tenetora/state/.commit-hooks.lock")
	if err != nil {
		return result, err
	}
	defer lock()
	var hooks *safeio.Store
	common, git, command, commandHash := "", "", "", ""
	if action == "install" {
		if !result.Git.Available {
			return result, errors.New("the project is not inside a Git worktree")
		}
		command, commandHash, err = selectRuntime(options)
		if err != nil {
			return result, err
		}
		git, err = selectGit()
		if err == nil {
			var actualRoot string
			actualRoot, err = gitMetadata(ctx, project.Path(), git, "--show-toplevel")
			if err == nil && actualRoot != project.Path() {
				err = errors.New("select the Git worktree root before installing project Hooks")
			}
		}
		if err == nil {
			common, err = gitMetadata(ctx, project.Path(), git, "--git-common-dir")
		}
		if err != nil {
			return result, err
		}
		hooks, err = hookStore(ctx, project, result.Git.HooksDir, common)
		if err != nil {
			return result, err
		}
		defer hooks.Close()
		hookLock, err := hooks.Lock(ctx, ".tenetora-hooks.lock")
		if err != nil {
			return result, err
		}
		defer hookLock()
		selectedDirectory, selectedCommon := result.Git.HooksDir, common
		options.commonSHA = digest([]byte(common))
		options.fence = func(ctx context.Context) error {
			if err := checkRoot(project); err != nil {
				return err
			}
			if err := checkRoot(hooks); err != nil {
				return err
			}
			directory, status := environmentstatus.EffectiveHooksDirectory(ctx, queryOptions(options))
			if status != "ready" || directory != selectedDirectory {
				return errors.New("effective Git Hook directory changed; selected resources preserved")
			}
			current, err := gitMetadata(ctx, project.Path(), git, "--git-common-dir")
			if err != nil || current != selectedCommon {
				return errors.New("Git common directory ownership changed")
			}
			actualRoot, err := gitMetadata(ctx, project.Path(), git, "--show-toplevel")
			if err != nil || actualRoot != project.Path() {
				return errors.New("selected Git worktree root changed")
			}
			return nil
		}
	}
	if err := recoverOperation(ctx, project, hooks, options.commonSHA); err != nil {
		result.RecoveryRequired = true
		return result, err
	}
	files := []*selectedFile{}
	defer func() {
		for _, file := range files {
			file.close()
		}
	}()
	add := func(store *safeio.Store, key, path string, content []byte, mode fs.FileMode) error {
		file, err := selectFile(store, key, path)
		if err != nil {
			return err
		}
		file.output, file.newMode = content, mode
		files = append(files, file)
		return nil
	}
	if hooks != nil {
		for _, name := range hookNames {
			file, err := selectFile(hooks, "hooks", name)
			if err != nil {
				return result, err
			}
			files = append(files, file)
			config := templateConfig{Name: name, HooksDir: hooks.Path(), CommonDir: common, GitCommand: git, Command: command, CommandSHA256: commandHash}
			if !within(project.Path(), hooks.Path()) && hooks.Path() != filepath.Join(common, "hooks") {
				config.Shared, config.CommonDir = true, ""
			}
			if file.input != nil {
				prior, parseErr := parseTemplate(file.content)
				if parseErr == nil && prior.Name == name && prior.HooksDir == hooks.Path() && string(template(prior)) == string(file.content) {
					config.Backup, config.BackupSHA256, config.BackupExecute, config.BackupMode = prior.Backup, prior.BackupSHA256, prior.BackupExecute, prior.BackupMode
					if prior.Backup != "" {
						raw, err := hooks.ReadFile(prior.Backup, maxHookBytes)
						if err != nil || digest(raw) != prior.BackupSHA256 {
							return result, errors.New("original Hook backup changed; current resources preserved")
						}
					}
				} else {
					id, err := nonce()
					if err != nil {
						return result, err
					}
					prefix, mode := ".tenetora-original-", fs.FileMode(0600)
					if runtime.GOOS != "windows" && file.mode&0111 != 0 {
						mode = 0700
					}
					if managed(file.content) {
						prefix, mode = ".tenetora-managed-backup-", 0600
					}
					backup := prefix + id + "-" + name
					if err := add(hooks, "hooks", backup, file.content, mode); err != nil {
						return result, err
					}
					// Place the private backup before its public wrapper.
					files[len(files)-1], files[len(files)-2] = files[len(files)-2], files[len(files)-1]
					if !managed(file.content) {
						config.Backup, config.BackupSHA256, config.BackupExecute, config.BackupMode = backup, digest(file.content), runtime.GOOS == "windows" || file.mode&0111 != 0, uint32(file.mode.Perm())
					} else {
						original, err := legacyOriginal(file.content, hooks.Path(), name)
						if err != nil {
							return result, err
						}
						if original != "" {
							priorOriginal, err := selectFile(hooks, "hooks", original)
							if err != nil {
								return result, err
							}
							if priorOriginal.input == nil {
								priorOriginal.close()
								return result, errors.New("legacy original Hook backup is missing; current wrapper preserved")
							}
							// Hold this exact input until all output files commit; its
							// fence also runs immediately before copying its bytes.
							if err := priorOriginal.check(); err != nil {
								priorOriginal.close()
								return result, err
							}
							newBackup := ".tenetora-original-" + id + "-" + name
							originalMode := fs.FileMode(0600)
							if runtime.GOOS != "windows" && priorOriginal.mode&0111 != 0 {
								originalMode = 0700
							}
							if err := add(hooks, "hooks", newBackup, priorOriginal.content, originalMode); err != nil {
								priorOriginal.close()
								return result, err
							}
							config.Backup, config.BackupSHA256, config.BackupExecute, config.BackupMode = newBackup, digest(priorOriginal.content), runtime.GOOS == "windows" || priorOriginal.mode&0111 != 0, uint32(priorOriginal.mode.Perm())
							files[len(files)-1].dependencies = append(files[len(files)-1].dependencies, priorOriginal)
							// The copied original must publish before the wrapper.
							last := len(files) - 1
							files[last], files[last-1] = files[last-1], files[last]
						}
					}
				}
			}
			file.output, file.newMode = template(config), file.wrapperMode()
		}
	}
	ignore, err := selectFile(project, "project", ".tenetora/.gitignore")
	if err != nil {
		return result, err
	}
	files = append(files, ignore)
	ignore.output, ignore.newMode = append([]byte{}, ignore.content...), 0600
	if ignore.input != nil {
		ignore.newMode = ignore.mode
	}
	for _, entry := range []string{"state/commit-hooks.json", "state/commit-hooks-operation.json", "state/.commit-hooks.lock", "state/commit-hooks-legacy-*.json"} {
		found := false
		for _, line := range strings.Split(string(ignore.output), "\n") {
			if strings.TrimSpace(line) == entry {
				found = true
			}
		}
		if !found {
			if len(ignore.output) > 0 && ignore.output[len(ignore.output)-1] != '\n' {
				ignore.output = append(ignore.output, '\n')
			}
			ignore.output = append(ignore.output, []byte(entry+"\n")...)
		}
	}
	state := preference{Version: 2, Decision: action, UpdatedAt: options.Now.UTC().Format(time.RFC3339), Scope: "project", InstallStrategy: "managed-git-hooks"}
	if action == "install" {
		state.CLILocator = &locator{Kind: "command-sha256", SHA256: digest([]byte(command)), ExecutableSHA256: commandHash}
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return result, err
	}
	if err := add(project, "project", StatePath, append(raw, '\n'), 0600); err != nil {
		return result, err
	}
	stateInput := files[len(files)-1]
	if stateInput.input != nil {
		var prior preference
		var fields map[string]json.RawMessage
		if strictjson.Decode(stateInput.content, &prior) != nil || strictjson.Decode(stateInput.content, &fields) != nil || prior.Version != 2 || fields["cli_command"] != nil {
			id, err := nonce()
			if err != nil {
				return result, err
			}
			if err := add(project, "project", ".tenetora/state/commit-hooks-legacy-"+id+".json", stateInput.content, 0600); err != nil {
				return result, err
			}
			files[len(files)-1], files[len(files)-2] = files[len(files)-2], files[len(files)-1]
		}
	}
	committed, applyErr := applyFiles(ctx, options, project, hooks, files)
	updated, statusErr := Status(ctx, options)
	updated.OperationCommitted = committed
	if applyErr != nil {
		updated.Status = "error"
		if committed {
			updated.RecoveryRequired = true
			updated.RecoveryStatus = "committed-feedback-unconfirmed"
		}
	}
	return updated, errors.Join(applyErr, statusErr)
}

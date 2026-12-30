package githooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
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

type MachineHookResult struct {
	Status       string   `json:"status"`
	Updated      []string `json:"updated,omitempty"`
	Preserved    []string `json:"preserved,omitempty"`
	StateChanged bool     `json:"state_changed,omitempty"`
}

type MachineHookInput struct {
	Store     string `json:"store"`
	Path      string `json:"path"`
	Present   bool   `json:"present"`
	Mode      uint32 `json:"mode"`
	Digest    string `json:"sha256"`
	After     string `json:"after_sha256"`
	NativeID  string `json:"native_id,omitempty"`
	AfterMode uint32 `json:"after_mode"`
}

type MachineHookBefore struct {
	Root   string             `json:"root"`
	Hooks  string             `json:"hooks"`
	Common string             `json:"common"`
	Inputs []MachineHookInput `json:"inputs"`
}

type MachineHooks struct {
	options               Options
	project               *safeio.Store
	hooks                 *safeio.Store
	files                 []*selectedFile
	existing              []*selectedFile
	scope                 MachineHookBefore
	result                MachineHookResult
	sharedWrappersUpdated bool
}

func MachineIgnoreRules() []string {
	return []string{"state/commit-hooks.json", "state/commit-hooks-operation.json", "state/.commit-hooks.lock", "state/commit-hooks-legacy-*.json"}
}

func (p *MachineHooks) NeedsIgnorePreparation() bool { return p != nil && p.result.StateChanged }

func (p *MachineHooks) Close() error {
	if p == nil {
		return nil
	}
	for _, file := range append(slices.Clone(p.files), p.existing...) {
		file.close()
	}
	var err error
	if p.hooks != nil {
		err = p.hooks.Close()
	}
	return errors.Join(err, p.project.Close())
}

func (p *MachineHooks) add(store *safeio.Store, key, path string, raw []byte, mode fs.FileMode) error {
	selected, err := selectFile(store, key, path)
	if err != nil {
		return err
	}
	selected.output, selected.newMode = raw, mode
	p.files = append(p.files, selected)
	return nil
}

// CaptureMachine observes the existing managed wrappers only. The controller
// publishes the complete Before before Apply can enter the Hook writer.
func CaptureMachine(ctx context.Context, options Options, command, sha string, captured ...*MachineHooks) (out *MachineHooks, returned error) {
	if !filepath.IsAbs(command) || !journalDigest.MatchString(sha) {
		return nil, errors.New("verified target Hook command is required")
	}
	root, err := installregistry.NormalizePath(options.Root, options.Homes.UserHome)
	if err != nil {
		return nil, err
	}
	project, err := safeio.Open(root)
	if err != nil {
		return nil, err
	}
	if mode, err := project.EntryKind(".tenetora"); errors.Is(err, fs.ErrNotExist) {
		return nil, project.Close()
	} else if err != nil || !mode.IsDir() {
		return nil, errors.Join(safeio.ErrChanged, err, project.Close())
	}
	p := &MachineHooks{options: options, project: project, scope: MachineHookBefore{Root: root},
		result: MachineHookResult{Status: "current"}}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, p.Close())
		}
	}()
	if err := p.openEffectiveHooks(ctx); err != nil {
		return nil, err
	}
	if err := p.checkOperationAvailable(); err != nil {
		return nil, err
	}
	if p.hooks != nil {
		shared, err := p.sharedPublisher(captured)
		if err != nil {
			return nil, err
		}
		if shared == nil {
			if err := p.planManagedWrappers(ctx, command, sha); err != nil {
				return nil, err
			}
		} else {
			p.sharedWrappersUpdated = len(shared.result.Updated) != 0
			p.result.Preserved = slices.Clone(shared.result.Preserved)
		}
	}
	if err := p.planPreference(command, sha); err != nil {
		return nil, err
	}
	for _, file := range p.files {
		entry := MachineHookInput{Store: file.key, Path: file.path, Present: file.input != nil,
			Mode: uint32(file.mode), Digest: digest(file.content), After: digest(file.output), AfterMode: uint32(file.newMode)}
		if entry.Present {
			facts, err := file.input.Facts()
			if err := errors.Join(err, file.check()); err != nil || facts.SHA256 != entry.Digest {
				return nil, errors.Join(safeio.ErrChanged, err)
			}
			entry.NativeID = facts.NativeID
		}
		p.scope.Inputs = append(p.scope.Inputs, entry)
	}
	if len(p.files) == 0 {
		p.result.Status = "current"
	}
	return p, p.Check(ctx)
}

func (p *MachineHooks) sharedPublisher(captured []*MachineHooks) (*MachineHooks, error) {
	info, err := p.hooks.RootInfo()
	if err != nil {
		return nil, err
	}
	for _, previous := range captured {
		if previous.hooks == nil {
			continue
		}
		selected, err := previous.hooks.RootInfo()
		if err != nil {
			return nil, err
		}
		if p.scope.Hooks != previous.scope.Hooks && !os.SameFile(info, selected) {
			continue
		}
		if p.scope.Hooks != previous.scope.Hooks || !os.SameFile(info, selected) {
			return nil, safeio.ErrChanged
		}
		if p.scope.Common != previous.scope.Common &&
			(!p.externalHooks() || !previous.externalHooks()) && len(previous.result.Updated) != 0 {
			return nil, errors.New("managed Hook directory is shared by incompatible Git roots")
		}
		return previous, nil
	}
	return nil, nil
}

func (p *MachineHooks) externalHooks() bool {
	return !within(p.project.Path(), p.scope.Hooks) && p.scope.Hooks != filepath.Join(p.scope.Common, "hooks")
}

func (p *MachineHooks) openEffectiveHooks(ctx context.Context) error {
	directory, state := environmentstatus.EffectiveHooksDirectory(ctx, queryOptions(p.options))
	if state != "ready" || directory == "" {
		return nil
	}
	git, err := selectGit()
	if err != nil {
		return err
	}
	root, err := gitMetadata(ctx, p.project.Path(), git, "--show-toplevel")
	if err != nil {
		return err
	}
	if root != p.project.Path() {
		return nil
	}
	common, err := gitMetadata(ctx, root, git, "--git-common-dir")
	if err != nil {
		return err
	}
	probe, err := safeio.Open(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := probe.Close(); err != nil {
		return err
	}
	hooks, err := hookStore(ctx, p.project, directory, common)
	if err != nil {
		return err
	}
	p.hooks, p.scope.Hooks, p.scope.Common = hooks, hooks.Path(), common
	p.options.commonSHA = digest([]byte(common))
	p.options.fence = func(ctx context.Context) error {
		if err := errors.Join(checkRoot(p.project), checkRoot(p.hooks)); err != nil {
			return err
		}
		actual, state := environmentstatus.EffectiveHooksDirectory(ctx, queryOptions(p.options))
		commonNow, err := gitMetadata(ctx, root, git, "--git-common-dir")
		if err != nil || state != "ready" || actual != directory || commonNow != common {
			return errors.Join(safeio.ErrChanged, err)
		}
		return ctx.Err()
	}
	return p.options.fence(ctx)
}

func (p *MachineHooks) checkOperationAvailable() error {
	selected, err := selectFile(p.project, "project", operationPath)
	if err != nil {
		return err
	}
	defer selected.close()
	if selected.input == nil {
		return nil
	}
	j, err := decodeJournal(selected.content, p.project.Fingerprint())
	if err != nil || j.Status == "applying" || j.MachineBefore != nil && j.Status != "rolled-back" {
		return errors.Join(errors.New("previous Hook operation needs recovery"), err)
	}
	return nil
}

func (p *MachineHooks) planManagedWrappers(ctx context.Context, command, sha string) error {
	git, err := selectGit()
	if err != nil {
		return err
	}
	for _, name := range hookNames {
		file, err := selectFile(p.hooks, "hooks", name)
		if err != nil {
			return err
		}
		if file.input == nil || !managed(file.content) {
			if file.input != nil {
				p.result.Preserved = append(p.result.Preserved, name)
			}
			p.existing = append(p.existing, file)
			continue
		}
		config := templateConfig{Name: name, HooksDir: p.hooks.Path(), CommonDir: p.scope.Common,
			GitCommand: git, Command: command, CommandSHA256: sha}
		if p.externalHooks() {
			config.Shared, config.CommonDir = true, ""
		}
		prior, err := parseTemplate(file.content)
		if bytes.Contains(file.content, []byte(templatePrefix)) {
			releases := filepath.Join(p.options.Homes.RuntimeHome, "releases")
			if err != nil || prior.Name != name || prior.HooksDir != p.hooks.Path() ||
				prior.Shared != config.Shared || prior.CommonDir != config.CommonDir ||
				!within(releases, prior.Command) || !bytes.Equal(template(prior), file.content) {
				p.result.Preserved = append(p.result.Preserved, name)
				p.existing = append(p.existing, file)
				continue
			}
			config.Backup, config.BackupSHA256, config.BackupExecute, config.BackupMode = prior.Backup, prior.BackupSHA256, prior.BackupExecute, prior.BackupMode
			if prior.Backup != "" {
				selected, err := selectFile(p.hooks, "hooks", prior.Backup)
				if err != nil {
					file.close()
					return err
				}
				p.existing = append(p.existing, selected)
				if selected.input == nil || digest(selected.content) != prior.BackupSHA256 {
					file.close()
					return errors.New("original Hook backup changed")
				}
			}
		} else {
			original, err := legacyOriginal(file.content, p.hooks.Path(), name)
			if err != nil {
				file.close()
				return err
			}
			if original != "" {
				selected, err := selectFile(p.hooks, "hooks", original)
				if err != nil {
					file.close()
					return err
				}
				p.existing = append(p.existing, selected)
				if selected.input == nil {
					file.close()
					return errors.New("legacy original Hook backup is missing")
				}
				id, err := nonce()
				if err != nil {
					file.close()
					return err
				}
				config.Backup = ".tenetora-original-" + id + "-" + name
				config.BackupSHA256, config.BackupExecute, config.BackupMode = digest(selected.content), runtime.GOOS == "windows" || selected.mode&0111 != 0, uint32(selected.mode.Perm())
				mode := fs.FileMode(0600)
				if config.BackupExecute && runtime.GOOS != "windows" {
					mode = 0700
				}
				if err := p.add(p.hooks, "hooks", config.Backup, selected.content, mode); err != nil {
					file.close()
					return err
				}
			}
		}
		file.output, file.newMode = template(config), file.wrapperMode()
		if bytes.Equal(file.output, file.content) && file.newMode == file.mode {
			p.existing = append(p.existing, file)
			continue
		}
		id, err := nonce()
		if err != nil {
			file.close()
			return err
		}
		if err := p.add(p.hooks, "hooks", ".tenetora-managed-backup-"+id+"-"+name, file.content, 0600); err != nil {
			file.close()
			return err
		}
		p.files = append(p.files, file)
		p.result.Updated = append(p.result.Updated, name)
	}
	return ctx.Err()
}

func (p *MachineHooks) planPreference(command, sha string) error {
	state, err := selectFile(p.project, "project", StatePath)
	if err != nil {
		return err
	}
	var prior preference
	legacy := state.input != nil && (strictjson.Decode(state.content, &prior) != nil || prior.Version != 2)
	if legacy {
		var fields map[string]json.RawMessage
		if strictjson.Decode(state.content, &fields) == nil {
			_ = json.Unmarshal(fields["decision"], &prior.Decision)
		}
	}
	refreshSharedPreference := p.sharedWrappersUpdated && !legacy && prior.Decision == "install" &&
		(prior.CLILocator == nil || prior.CLILocator.SHA256 != digest([]byte(command)) || prior.CLILocator.ExecutableSHA256 != sha)
	if len(p.result.Updated) == 0 && !legacy && !refreshSharedPreference {
		p.existing = append(p.existing, state)
		return nil
	}
	defer state.close()
	if !p.options.SharedIgnore {
		ignore, err := selectFile(p.project, "project", ".tenetora/.gitignore")
		if err != nil {
			return err
		}
		ignore.output, ignore.newMode = append([]byte{}, ignore.content...), 0600
		if ignore.input != nil {
			ignore.newMode = ignore.mode
		}
		for _, line := range MachineIgnoreRules() {
			if !slices.Contains(strings.Split(string(ignore.output), "\n"), line) {
				if len(ignore.output) != 0 && ignore.output[len(ignore.output)-1] != '\n' {
					ignore.output = append(ignore.output, '\n')
				}
				ignore.output = append(ignore.output, line+"\n"...)
			}
		}
		p.files = append(p.files, ignore)
	}
	if legacy {
		id, err := nonce()
		if err != nil {
			return err
		}
		if err := p.add(p.project, "project", ".tenetora/state/commit-hooks-legacy-"+id+".json", state.content, 0600); err != nil {
			return err
		}
	}
	decision := prior.Decision
	if len(p.result.Updated) != 0 {
		decision = "install"
	} else if !refreshSharedPreference && decision != "decline" && decision != "defer" && decision != "pending" {
		decision = "pending"
	}
	next := preference{Version: 2, Decision: decision, UpdatedAt: p.options.Now.UTC().Format(time.RFC3339), Scope: "project", InstallStrategy: "managed-git-hooks"}
	if decision == "install" {
		next.CLILocator = &locator{Kind: "command-sha256", SHA256: digest([]byte(command)), ExecutableSHA256: sha}
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	p.result.StateChanged = true
	return p.add(p.project, "project", StatePath, append(raw, '\n'), 0600)
}

func (p *MachineHooks) EncodeBefore() ([]byte, error) { return json.Marshal(p.scope) }

func (p *MachineHooks) Check(ctx context.Context) error {
	if p.options.fence != nil {
		if err := p.options.fence(ctx); err != nil {
			return err
		}
	}
	for _, file := range append(slices.Clone(p.files), p.existing...) {
		if err := file.check(); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (p *MachineHooks) Apply(ctx context.Context, control *safeio.Store, proof safeio.PublicationProof) (MachineHookResult, error) {
	want, err := p.EncodeBefore()
	if err != nil {
		return p.result, err
	}
	raw, input, err := control.SelectPublicationInput(ctx, proof, proof.Path, strictjson.MaxBytes)
	if err != nil {
		return p.result, err
	}
	defer input.Close()
	if !bytes.Equal(raw, want) {
		return p.result, safeio.ErrChanged
	}
	if err := p.Check(ctx); err != nil {
		return p.result, err
	}
	if err := p.checkOperationAvailable(); err != nil {
		return p.result, err
	}
	if len(p.files) == 0 {
		return p.result, nil
	}
	release, err := p.project.Lock(ctx, ".tenetora/state/.commit-hooks.lock")
	if err != nil {
		return p.result, err
	}
	defer release()
	if p.hooks != nil {
		hookLock, err := p.hooks.Lock(ctx, ".tenetora-hooks.lock")
		if err != nil {
			return p.result, err
		}
		defer hookLock()
	}
	if err := p.checkOperationAvailable(); err != nil {
		return p.result, err
	}
	if err := p.Check(ctx); err != nil {
		return p.result, err
	}
	o := p.options
	o.machineBefore = &proof
	committed, err := applyFiles(ctx, o, p.project, p.hooks, p.files)
	if committed {
		p.result.Status = "updated"
	}
	return p.result, err
}

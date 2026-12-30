package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/codexassessment"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const codexRepairSnapshot = "codex-registration-repair"
const codexLegacyCacheBase = "plugins/cache/agent-harness-local/agent-harness"

type CodexRepairResult struct {
	Backup         string   `json:"backup"`
	ArchivedCaches []string `json:"archived_caches"`
}

type codexCacheBefore struct {
	Name     string `json:"name"`
	NativeID string `json:"native_id"`
}

type codexRepairBefore struct {
	Profile   string             `json:"profile"`
	ProfileID string             `json:"profile_id"`
	ConfigSHA string             `json:"config_sha256"`
	Caches    []codexCacheBefore `json:"caches"`
}

func codexRepairProfile(o installplan.Options) string {
	return environmentstatus.ToolConfigurationHome("codex", "global", o.Root, o.Homes, o.Environment)
}

func AssessCodexRepair(ctx context.Context, options installplan.Options) (codexassessment.Assessment, error) {
	return codexassessment.Assess(ctx, codexassessment.Options{
		UserHome: options.Homes.OSUserHome, CodexHome: codexRepairProfile(options), TenetoraHome: options.Homes.RuntimeHome,
	})
}

func checkCodexRepairScope(o installplan.Options) error {
	if o.Action != "install" || o.Tools != "codex" || o.Scope != "global" || o.CodexHooks != "native" ||
		!o.Force || !o.RequireFull || o.Existing || o.AllowSkillsOnly || o.PruneShadowed {
		return errors.New("legacy registration repair requires an explicit native global Codex installation")
	}
	return nil
}

func captureCodexRepair(ctx context.Context, o installplan.Options) (before codexRepairBefore, returned error) {
	assessment, err := AssessCodexRepair(ctx, o)
	if err != nil || !assessment.Recoverable() {
		return before, errors.Join(errors.New("legacy Codex assessment changed before repair"), err)
	}
	before.Profile, before.ConfigSHA = codexRepairProfile(o), assessment.ConfigSHA256
	store, err := safeio.Open(before.Profile)
	if err != nil {
		return before, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return before, err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	facts, err := root.Facts()
	if err != nil {
		return before, err
	}
	before.ProfileID = facts.NativeID
	for _, relative := range assessment.LegacyCaches {
		name := path.Base(relative)
		if relative != path.Join(codexLegacyCacheBase, name) || safeio.ValidateComponent(name) != nil {
			return before, safeio.ErrChanged
		}
		dir, err := store.OpenDirectory(relative)
		if err != nil {
			return before, err
		}
		id, err := safeio.DirectoryIdentity(dir)
		if err = errors.Join(err, dir.Close()); err != nil {
			return before, err
		}
		before.Caches = append(before.Caches, codexCacheBefore{Name: name, NativeID: id})
	}
	if err := root.CheckDirectory(ctx, store, "."); err != nil {
		return before, err
	}
	return before, nil
}

func (b codexRepairBefore) snapshot() (privateSnapshot, error) {
	raw, err := json.Marshal(b)
	return privateSnapshot{Key: codexRepairSnapshot, Kind: codexRepairSnapshot, Payload: raw}, err
}

func readCodexRepair(ctx context.Context, j *machineJournal, ref snapshotReference, o installplan.Options) (codexRepairBefore, error) {
	var b codexRepairBefore
	if !o.CodexLegacyRepair || ref.Key != codexRepairSnapshot || ref.Kind != codexRepairSnapshot {
		return b, ErrRecovery
	}
	raw, input, err := j.store.SelectPublicationInput(ctx, ref.Proof, ref.Path, strictjson.MaxBytes)
	if err != nil {
		return b, err
	}
	if err := errors.Join(strictjson.Decode(raw, &b), input.Close()); err != nil {
		return b, err
	}
	if b.Profile != codexRepairProfile(o) || b.ProfileID == "" || len(b.ConfigSHA) != 64 || len(b.Caches) > 512 {
		return b, ErrRecovery
	}
	seen := make(map[string]bool, len(b.Caches))
	for _, cache := range b.Caches {
		if safeio.ValidateComponent(cache.Name) != nil || cache.NativeID == "" || seen[cache.Name] {
			return b, ErrRecovery
		}
		seen[cache.Name] = true
	}
	return b, nil
}

func withCodexRepairProfile(ctx context.Context, b codexRepairBefore, apply func(*safeio.Store) error) (returned error) {
	store, err := safeio.Open(b.Profile)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	facts, err := root.Facts()
	if err != nil || facts.NativeID != b.ProfileID {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err := root.CheckDirectory(ctx, store, "."); err != nil {
		return err
	}
	return errors.Join(apply(store), root.CheckDirectory(ctx, store, "."))
}

func codexRepairArchive(id string) string {
	return path.Join(".tenetora-go/legacy-cache-backups", id)
}

func (b codexRepairBefore) backupConfig(ctx context.Context, j *machineJournal) (result CodexRepairResult, returned error) {
	result.ArchivedCaches = []string{}
	err := withCodexRepairProfile(ctx, b, func(store *safeio.Store) (returned error) {
		raw, input, err := store.SelectInput(ctx, "config.toml", codexassessment.MaxConfigBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, input.Close()) }()
		if digest(raw) != b.ConfigSHA {
			return safeio.ErrChanged
		}
		name := j.recordPath("codex-before.toml")
		if _, err := j.publish(ctx, name, raw); err != nil {
			return err
		}
		result.Backup = filepath.Join(j.store.Path(), name)
		return input.Check(ctx, store, "config.toml")
	})
	return result, err
}

func (b codexRepairBefore) archiveCaches(ctx context.Context, id string, result *CodexRepairResult, checkpoint func(string) error) error {
	if len(b.Caches) == 0 {
		return nil
	}
	return withCodexRepairProfile(ctx, b, func(store *safeio.Store) error {
		archive := codexRepairArchive(id)
		if err := store.EnsureDirectory(ctx, archive); err != nil {
			return err
		}
		for index, cache := range b.Caches {
			from, to := path.Join(codexLegacyCacheBase, cache.Name), path.Join(archive, cache.Name)
			if !codexassessment.OwnsLegacyCache(filepath.Join(b.Profile, filepath.FromSlash(from))) {
				return safeio.ErrChanged
			}
			if err := moveCodexCache(ctx, store, from, to, cache.NativeID); err != nil {
				return err
			}
			result.ArchivedCaches = append(result.ArchivedCaches, filepath.Join(b.Profile, filepath.FromSlash(to)))
			if err := checkpoint(fmt.Sprintf("after-codex-legacy-cache:%d", index)); err != nil {
				return err
			}
		}
		return nil
	})
}

func chooseCodexCache(store *safeio.Store, name, expectedID string) (*os.Root, error) {
	dir, err := store.OpenDirectory(name)
	if err != nil {
		return nil, err
	}
	id, err := safeio.DirectoryIdentity(dir)
	if err != nil || id != expectedID {
		return nil, errors.Join(safeio.ErrChanged, err, dir.Close())
	}
	return dir, nil
}

func moveCodexCache(ctx context.Context, store *safeio.Store, from, to, id string) error {
	dir, err := chooseCodexCache(store, from, id)
	if err != nil {
		return err
	}
	return errors.Join(store.MoveDirectory(ctx, from, to, dir), dir.Close())
}

func (b codexRepairBefore) restoreCaches(ctx context.Context, id string) (changed bool, returned error) {
	if len(b.Caches) == 0 {
		return false, nil
	}
	returned = withCodexRepairProfile(ctx, b, func(store *safeio.Store) error {
		archive := codexRepairArchive(id)
		if _, err := store.EntryKind(archive); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		for index := len(b.Caches) - 1; index >= 0; index-- {
			cache := b.Caches[index]
			from, to := path.Join(archive, cache.Name), path.Join(codexLegacyCacheBase, cache.Name)
			if _, err := store.EntryKind(from); errors.Is(err, fs.ErrNotExist) {
				dir, err := chooseCodexCache(store, to, cache.NativeID)
				if err != nil {
					return err
				}
				if err := errors.Join(store.ConfirmDirectoryDurable(ctx, to, dir), dir.Close()); err != nil {
					return err
				}
				continue
			} else if err != nil {
				return err
			}
			changed = true
			if err := moveCodexCache(ctx, store, from, to, cache.NativeID); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, returned
}

func (b codexRepairBefore) committedResult(ctx context.Context, j *machineJournal, proof safeio.PublicationProof) (result CodexRepairResult, returned error) {
	result.ArchivedCaches = []string{}
	backupName := j.recordPath("codex-before.toml")
	if proof.Path != backupName || proof.SHA != b.ConfigSHA {
		return result, ErrRecovery
	}
	if err := j.qualifyPath(ctx, backupName); err != nil {
		return result, err
	}
	if err := j.store.ConfirmPublicationDurable(ctx, proof, codexassessment.MaxConfigBytes); err != nil {
		return result, errors.Join(ErrRecovery, err)
	}
	result.Backup = filepath.Join(j.store.Path(), backupName)
	returned = withCodexRepairProfile(ctx, b, func(store *safeio.Store) error {
		for _, cache := range b.Caches {
			original := path.Join(codexLegacyCacheBase, cache.Name)
			if _, err := store.EntryKind(original); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(ErrRecovery, err)
			}
			name := path.Join(codexRepairArchive(j.id), cache.Name)
			dir, err := chooseCodexCache(store, name, cache.NativeID)
			if err != nil {
				return err
			}
			if err := errors.Join(store.ConfirmDirectoryDurable(ctx, name, dir), dir.Close()); err != nil {
				return err
			}
			result.ArchivedCaches = append(result.ArchivedCaches, filepath.Join(b.Profile, filepath.FromSlash(name)))
		}
		return nil
	})
	return result, returned
}

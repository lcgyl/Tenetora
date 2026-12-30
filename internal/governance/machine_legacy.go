package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
)

type ownedLegacyPlan struct {
	tree           legacyTree
	adapters       []legacyFile
	tracked        bool
	backup         *safeio.Store
	backupPath     string
	gitPrivacyBody []byte
}

const legacyGitExclude = ".git/info/exclude"

func ClassifyMachineGovernance(ctx context.Context, root, home string) (Classification, error) {
	store, err := openClassificationRoot(root)
	if err != nil {
		return classification("unsafe", "project-root-unavailable"), ctx.Err()
	}
	defer store.Close()
	value, err := classifyAtStore(ctx, store, home)
	if err != nil {
		return value, err
	}
	return classifyMachineLayout(ctx, store, home, value)
}

func classifyMachineLayout(ctx context.Context, store *safeio.Store, home string, value Classification) (Classification, error) {
	if value.Status == "canonical-invalid" && value.Code == "canonical-manifest-missing" && nativeMigrationShell(ctx, store) {
		return classifyLegacy(ctx, store, store.Path(), home)
	}
	return value, nil
}

func (p *MachineKeep) IsLegacyMigration() bool { return p.before.LegacyNativeID != "" }

func (p *MachineKeep) RegistrationClassification() Classification {
	return p.before.RegistrationClassification()
}

func (p MachineKeepBefore) RegistrationClassification() Classification {
	if p.LegacyNativeID == "" {
		return p.Classification
	}
	return Classification{Status: "canonical", ProjectID: p.MigratedProjectID}
}

func (p *MachineKeep) captureOwnedLegacy(ctx context.Context, value Classification, now time.Time) error {
	var err error
	p.legacy, err = p.store.SelectMetadata(ctx, Legacy, safeio.MetadataObserve)
	if err != nil {
		return err
	}
	legacyFacts, err := p.legacy.Facts()
	if err != nil || legacyFacts.Kind != "directory" {
		return errors.Join(safeio.ErrChanged, err)
	}
	rootFacts, err := p.root.Facts()
	if err != nil {
		return err
	}
	p.before = MachineKeepBefore{Format: machineKeepFormat, RootSHA256: p.store.Fingerprint(),
		RootNativeID: rootFacts.NativeID, LegacyNativeID: legacyFacts.NativeID,
		Classification: value, Inputs: []MachineKeepInput{}}
	if runtime.GOOS == "windows" {
		original, err := p.store.OpenDirectory(Legacy)
		if err != nil {
			return err
		}
		selected, err := p.store.CaptureLegacyRetirementSource(ctx, original)
		if err := errors.Join(err, original.Close()); err != nil {
			return err
		}
		if selected.DirectoryID != legacyFacts.NativeID || selected.RootID != rootFacts.NativeID {
			return safeio.ErrChanged
		}
		p.before.LegacySource = selected
	}
	if _, err := p.store.EntryKind(Canonical); !errors.Is(err, fs.ErrNotExist) {
		p.canonical, err = p.store.SelectMetadata(ctx, Canonical, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		facts, err := p.canonical.Facts()
		if err != nil || facts.Kind != "directory" || !nativeMigrationShell(ctx, p.store) {
			return errors.Join(safeio.ErrChanged, err)
		}
		p.before.CanonicalNativeID = facts.NativeID
	}
	p.snapshot, err = canonicalMigrationSnapshotAt(ctx, p.store)
	if err != nil {
		return err
	}
	entries, err := json.Marshal(p.snapshot.Entries)
	if err != nil {
		return err
	}
	p.before.InventorySHA256 = digest(entries)
	tree, err := captureLegacyTree(ctx, p.store, Legacy)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(tree, func(file legacyFile) bool {
		return slices.Contains([]string{"README.md", "INDEX.md", "state", "changes"}, file.Path)
	}) {
		return errors.New("legacy migration lacks a recognizable governance record")
	}
	p.before.LegacyTreeSHA256 = legacyTreeDigest(tree)
	adapters, err := legacyAdapterInputs(ctx, p.store)
	if err != nil {
		return err
	}
	p.before.LegacyBackupSHA256 = digest(legacyBackupInventory(tree, adapters))
	tracked, err := source.LifecycleTracked(ctx, p.store.Path(), Legacy)
	if err != nil {
		return err
	}
	p.legacyPlan = &ownedLegacyPlan{tree: tree, adapters: adapters, tracked: tracked}
	for _, adapter := range adapters {
		if adapter.Raw != nil {
			if err := p.captureOwnedInput(ctx, adapter.Path, adapter); err != nil {
				return err
			}
		}
	}
	pointer, _, _, err := inspectInitTransaction(ctx, p.store)
	if err != nil {
		return err
	}
	p.before.PriorInitID, p.before.PriorInitEvent = pointer.ID, pointer.EventID
	p.before.NormalizationID, err = initIdentifier()
	if err != nil {
		return err
	}
	writes, err := legacyMigrationWrites(tree, adapters, value, p.before.NormalizationID, tracked, now)
	if err != nil {
		return err
	}
	writes = p.mergeLegacyGitPolicy(writes, adapters)
	writes, err = p.planLegacyAdapterPrivacy(ctx, writes, adapters)
	if err != nil {
		return err
	}
	var ignore []byte
	for _, file := range p.snapshot.Files {
		if Canonical+"/"+file.Path == canonicalIgnore {
			ignore = file.Raw
			if err := p.captureOwnedInput(ctx, canonicalIgnore, file); err != nil {
				return err
			}
		}
	}
	if prepared := initPrivacyContent(ignore); !bytes.Equal(prepared, ignore) {
		p.before.PrivacySHA256 = digest(prepared)
	}
	sourcePaths := []string{}
	for _, file := range tree {
		if !file.Directory {
			sourcePaths = append(sourcePaths, Legacy+"/"+file.Path)
		}
	}
	if err := preserveMigratedSkillPrivacyWithExclude(ctx, p.store, &writes, sourcePaths, p.machineGitPolicyPath(), &p.privacyIndex); err != nil {
		return err
	}
	report, err := legacyRewriteReport(tree, adapters, value)
	if err != nil {
		return err
	}
	manifest := &writes[len(writes)-1]
	resultManifest, err := ParseManifest(manifest.After)
	if err != nil || manifest.Path != Canonical+"/manifest.json" {
		return errors.Join(safeio.ErrChanged, err)
	}
	manifest.MigrationReport = report
	p.before.MigratedProjectID = resultManifest.ProjectID
	guards := make([]legacyAdapterVersion, 0, len(adapters))
	for _, file := range adapters {
		guard := legacyAdapterVersion{file.Path, digest(file.Raw), uint32(file.Mode), file.Raw != nil}
		for _, write := range writes {
			if write.Path == file.Path {
				guard.SHA, guard.Mode, guard.Present = digest(write.After), uint32(write.AfterMode), true
				break
			}
		}
		guards = append(guards, guard)
	}
	id := p.before.NormalizationID
	intent := legacyMigrationIntent{Retirement: legacyRetirement{ID: id, TreeSHA: p.before.LegacyTreeSHA256,
		DirectoryID: p.before.LegacyNativeID, State: "pending"}, Adapters: guards, PrivacyIndex: p.privacyIndex, Source: p.before.LegacySource}
	write := initWrite{Path: legacyIntentPath(id), After: jsonDocument(intent), AfterMode: 0600}
	p.writes = slices.Insert(writes, len(writes)-1, write)
	if len(p.writes) > 512 {
		return errors.New("migration exceeds native transaction file bound")
	}
	if err := p.checkOwnedLegacyBefore(ctx); err != nil {
		return err
	}
	_, err = p.EncodeBefore()
	return err
}

func appendPrivateAdapterRules(raw []byte, rules []string) []byte {
	result := slices.Clone(raw)
	for _, rule := range rules {
		if slices.ContainsFunc(bytes.Split(result, []byte{'\n'}), func(line []byte) bool {
			return string(bytes.TrimSuffix(line, []byte{'\r'})) == rule
		}) {
			continue
		}
		if len(result) > 0 && result[len(result)-1] != '\n' {
			result = append(result, '\n')
		}
		result = append(result, rule...)
		result = append(result, '\n')
	}
	return result
}

func (p *MachineKeep) planLegacyAdapterPrivacy(ctx context.Context, writes []initWrite, adapters []legacyFile) ([]initWrite, error) {
	var candidates []string
	for _, write := range writes {
		if write.BeforePresent && write.Path != legacyGitExclude && !strings.HasPrefix(write.Path, Canonical+"/") {
			candidates = append(candidates, write.Path)
		}
	}
	if len(candidates) == 0 {
		return writes, nil
	}
	private, err := source.LifecyclePrivacy(ctx, p.store.Path(), candidates)
	if err != nil {
		return nil, err
	}
	for _, file := range candidates {
		if private[file] {
			p.before.PrivateAdapters = append(p.before.PrivateAdapters, file)
		}
	}
	if len(p.before.PrivateAdapters) == 0 {
		return writes, nil
	}
	exclude, rules, err := source.ProjectGitArtifactExcludes(ctx, p.store.Path(), p.before.PrivateAdapters)
	if err != nil {
		return nil, err
	}
	if err := p.checkLegacyCarrierPrivacy(ctx); err == nil {
		return writes, nil
	}
	if exclude != filepath.Join(p.store.Path(), filepath.FromSlash(legacyGitExclude)) {
		return nil, errors.New("private legacy adapter recovery requires protected publication carriers in the selected Git repository")
	}
	for _, adapter := range adapters {
		if adapter.Path != legacyGitExclude {
			continue
		}
		mode := adapter.Mode
		if adapter.Raw == nil {
			mode = 0600
		}
		p.legacyPlan.gitPrivacyBody = appendPrivateAdapterRules(adapter.Raw, rules)
		p.before.GitPrivacySHA256 = digest(p.legacyPlan.gitPrivacyBody)
		for n := range writes {
			if writes[n].Path == legacyGitExclude {
				writes[n].After = appendPrivateAdapterRules(writes[n].After, rules)
				return writes, nil
			}
		}
		writes = append(writes, initWrite{Path: legacyGitExclude, Before: adapter.Raw, BeforeMode: adapter.Mode,
			BeforePresent: adapter.Raw != nil, After: p.legacyPlan.gitPrivacyBody, AfterMode: mode, LegacyAdapter: true})
		sortMigrationWrites(writes)
		return writes, nil
	}
	return nil, safeio.ErrChanged
}

func (p *MachineKeep) checkLegacyCarrierPrivacy(ctx context.Context) error {
	for _, file := range p.before.PrivateAdapters {
		patterns, err := safeio.SameDirectoryPublicationArtifacts(filepath.Base(file))
		if err != nil {
			return err
		}
		parent := filepath.ToSlash(filepath.Dir(file))
		var probes []string
		for _, pattern := range patterns {
			leaf := strings.TrimSuffix(pattern, "*")
			for _, suffix := range []string{"", "00000000000000000000000000000000"} {
				probes = append(probes, filepath.ToSlash(filepath.Join(parent, leaf+suffix)))
			}
		}
		if err := source.VerifyLifecyclePrivateFiles(ctx, p.store.Path(), probes); err != nil {
			return errors.Join(errors.New("legacy private adapter publication carriers are visible to Git"), err)
		}
	}
	return nil
}

func (p *MachineKeep) privateAdapterArtifactContext(ctx context.Context) context.Context {
	if len(p.before.PrivateAdapters) == 0 {
		return ctx
	}
	return safeio.WithArtifactCheck(ctx, func(ctx context.Context, target string, carriers []string) error {
		if !slices.Contains(p.before.PrivateAdapters, target) {
			return nil
		}
		return source.VerifyLifecyclePrivateFiles(ctx, p.store.Path(), carriers)
	})
}

func (p *MachineKeep) prepareLegacyGitPrivacy(ctx context.Context, record func(MachinePrivacyPreparation) error) error {
	if p.before.GitPrivacySHA256 == "" {
		return p.checkLegacyCarrierPrivacy(ctx)
	}
	selected, err := source.ProjectRepositoryExclude(ctx, p.store.Path())
	if err != nil || selected != filepath.Join(p.store.Path(), filepath.FromSlash(legacyGitExclude)) {
		return errors.Join(safeio.ErrChanged, err)
	}
	prior, mode, exists, err := readInitVersion(p.store, legacyGitExclude)
	if err != nil {
		return err
	}
	if !exists {
		mode = 0600
	}
	body := p.legacyPlan.gitPrivacyBody
	if err := p.preparePrivacy(ctx, legacyGitExclude, prior, body, mode, exists, record); err != nil {
		return err
	}
	raw, input, err := p.store.SelectPublicationInput(ctx, p.gitPrivacyPreparation.After, legacyGitExclude, maxInitFileBytes)
	if err != nil {
		return err
	}
	p.gitPrivacyInput = input
	if !bytes.Equal(raw, body) {
		return safeio.ErrChanged
	}
	for n, write := range p.writes {
		if write.Path == legacyGitExclude {
			p.writes[n].Before, p.writes[n].BeforePresent, p.writes[n].BeforeMode = body, true, mode
			break
		}
	}
	return p.checkLegacyCarrierPrivacy(ctx)
}

func (p *MachineKeep) mergeLegacyGitPolicy(writes []initWrite, adapters []legacyFile) []initWrite {
	const projectExclude = ".git/info/exclude"
	if p.gitPolicy == nil || filepath.Join(p.store.Path(), filepath.FromSlash(projectExclude)) != p.gitPolicy.Path {
		return writes
	}
	for _, adapter := range adapters {
		if adapter.Path != projectExclude {
			continue
		}
		p.migratesGitPolicy = true
		for n, write := range writes {
			if write.Path == projectExclude {
				writes[n].After = source.RenderLifecycleExclude(write.After, p.gitPolicy.Rules)
				if bytes.Equal(writes[n].After, write.Before) {
					writes = slices.Delete(writes, n, n+1)
				}
				return writes
			}
		}
		body := source.RenderLifecycleExclude(adapter.Raw, p.gitPolicy.Rules)
		if bytes.Equal(body, adapter.Raw) {
			return writes
		}
		mode := adapter.Mode
		if adapter.Raw == nil {
			mode = p.gitPolicy.CreationMode
		}
		writes = append(writes, initWrite{Path: projectExclude, Before: adapter.Raw, BeforeMode: adapter.Mode,
			BeforePresent: adapter.Raw != nil, After: body, AfterMode: mode, LegacyAdapter: true})
		sortMigrationWrites(writes)
		return writes
	}
	return writes
}

func (p *MachineKeep) checkLegacySource(ctx context.Context) error {
	if err := p.legacy.CheckDirectory(ctx, p.store, Legacy); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		original, err := p.store.OpenDirectory(Legacy)
		if err != nil {
			return err
		}
		if err := errors.Join(p.store.CheckLegacyRetirementSource(ctx, original, p.before.LegacySource), original.Close()); err != nil {
			return err
		}
	}
	tree, err := captureLegacyTree(ctx, p.store, Legacy)
	if err != nil || legacyTreeDigest(tree) != p.before.LegacyTreeSHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	tracked, err := source.LifecycleTracked(ctx, p.store.Path(), Legacy)
	if err != nil || tracked != p.legacyPlan.tracked {
		return errors.Join(safeio.ErrChanged, err)
	}
	return p.legacy.CheckDirectory(ctx, p.store, Legacy)
}

func (p *MachineKeep) checkLegacyAdapters(ctx context.Context, own map[string]string) error {
	if err := checkMigrationWriteVersions(ctx, p.store, p.writes, own); err != nil {
		return err
	}
	actual, err := legacyAdapterInputs(ctx, p.store)
	if err != nil || len(actual) != len(p.legacyPlan.adapters) {
		return errors.Join(safeio.ErrChanged, err)
	}
	for n, file := range actual {
		before := p.legacyPlan.adapters[n]
		if file.Path != before.Path {
			return safeio.ErrChanged
		}
		if _, written := own[file.Path]; written {
			continue
		}
		if file.Path == legacyGitExclude && p.gitPrivacyInput != nil {
			if err := p.gitPrivacyInput.Check(ctx, p.store, file.Path); err != nil {
				return err
			}
			continue
		}
		if !bytes.Equal(file.Raw, before.Raw) || file.Mode != before.Mode || (file.Raw == nil) != (before.Raw == nil) {
			return safeio.ErrChanged
		}
		if input := p.inputVersion(file.Path); input != nil {
			if err := input.Check(ctx, p.store, file.Path); err != nil {
				return err
			}
		}
	}
	return source.ValidateLifecyclePrivacyIndex(ctx, p.store.Path(), p.privacyIndex)
}

func (p *MachineKeep) checkOwnedLegacyBefore(ctx context.Context) error {
	if err := p.checkRoots(ctx); err != nil {
		return err
	}
	actual, err := classifyAtStore(ctx, p.store, p.home)
	if err == nil {
		actual, err = classifyMachineLayout(ctx, p.store, p.home, actual)
	}
	if err != nil || actual.Status != "legacy-owned" || actual.SourceFingerprint != p.before.Classification.SourceFingerprint {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err := p.checkLegacySource(ctx); err != nil {
		return err
	}
	current, err := canonicalMigrationSnapshotAt(ctx, p.store)
	if err != nil || !sameNormalizationSnapshot(p.snapshot, current, nil) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return p.checkLegacyAdapters(ctx, nil)
}

func (p *MachineKeep) BindPreparedLegacyNamespace(ctx context.Context, selected *installcoord.PreparedTarget) (string, error) {
	if !p.IsLegacyMigration() || selected == nil {
		return "", safeio.ErrChanged
	}
	if p.canonical == nil {
		var err error
		p.canonical, err = p.store.SelectMetadata(ctx, Canonical, safeio.MetadataObserve)
		if err != nil {
			return "", err
		}
	}
	if err := selected.CheckSelectedMetadata(ctx, p.store, Canonical, p.canonical); err != nil {
		return "", err
	}
	facts, err := p.canonical.Facts()
	if err == nil {
		p.preparedCanonicalID = facts.NativeID
	}
	return facts.NativeID, err
}

func (p *MachineKeep) prepareLegacyBackup(ctx context.Context) (*safeio.Store, string, error) {
	backup, err := openMigrationBackupHome(ctx, p.home)
	if err != nil {
		return nil, "", err
	}
	relative, err := filepath.Rel(p.store.Path(), backup.Path())
	if err != nil || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, "", errors.Join(errors.New("migration backup home must be outside selected project"), err, backup.Close())
	}
	base := p.legacyBackupPath()
	base, err = backupLegacyAt(ctx, backup, base, p.legacyPlan.tree, p.legacyPlan.adapters)
	if err != nil {
		return nil, "", errors.Join(err, backup.Close())
	}
	return backup, base, nil
}

func (p *MachineKeep) legacyBackupPath() string {
	return "state/go-v1/governance-migration-backups/" + p.before.RootSHA256[:20] + "/" + p.before.NormalizationID
}

func (p *MachineKeep) verifyLegacyRetirementBackup(ctx context.Context) error {
	sourcePath := Legacy
	if _, err := p.store.EntryKind(sourcePath); errors.Is(err, fs.ErrNotExist) {
		sourcePath = retiredLegacyPath(p.before.NormalizationID)
	} else if err != nil {
		return err
	}
	selected, err := p.store.OpenDirectory(sourcePath)
	if err != nil {
		return err
	}
	defer selected.Close()
	id, err := safeio.DirectoryIdentity(selected)
	if err != nil || id != p.before.LegacyNativeID {
		return errors.Join(safeio.ErrChanged, err)
	}
	tree, err := captureLegacyTree(ctx, p.store, sourcePath)
	if err != nil || legacyTreeDigest(tree) != p.before.LegacyTreeSHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	backup, err := openMigrationBackupHome(ctx, p.home)
	if err != nil {
		return err
	}
	defer backup.Close()
	base := p.legacyBackupPath()
	raw, err := backup.ReadFile(base+"/inventory.json", 16*1024*1024)
	if err != nil || digest(raw) != p.before.LegacyBackupSHA256 {
		return errors.Join(errors.New("external legacy backup inventory no longer matches"), err)
	}
	for _, file := range tree {
		if file.Directory {
			continue
		}
		got, err := backup.ReadFile(base+"/.harness/"+file.Path, maxInitFileBytes)
		if err != nil || !bytes.Equal(got, file.Raw) {
			return errors.Join(errors.New("external legacy source backup no longer matches"), err)
		}
	}
	for _, file := range p.before.Inputs {
		if file.Path == canonicalIgnore {
			continue
		}
		got, err := backup.ReadFile(base+"/adapters/"+file.Path, maxInitFileBytes)
		if err != nil || digest(got) != file.SHA256 {
			return errors.Join(errors.New("external legacy adapter backup no longer matches"), err)
		}
	}
	return ctx.Err()
}

func (p *MachineKeep) prepareLegacyDirectories(ctx context.Context) error {
	for _, entry := range p.legacyPlan.tree {
		if !entry.Directory || entry.Path == "" {
			continue
		}
		relative := entry.Path
		if relative == "state/go-v1" || strings.HasPrefix(relative, "state/go-v1/") {
			relative = "changes/backups/" + p.before.NormalizationID + "/legacy-native-state/" + strings.TrimPrefix(relative, "state/")
		}
		if err := p.store.EnsureDirectory(ctx, Canonical+"/"+relative); err != nil {
			return err
		}
	}
	// The retirement intent requires this private parent before the final
	// inventory fence. Later file publications must not introduce directories.
	if err := p.store.EnsureDirectory(ctx, Canonical+"/changes/backups/"+p.before.NormalizationID); err != nil {
		return err
	}
	for _, write := range p.writes {
		if strings.HasPrefix(write.Path, Canonical+"/") {
			if err := p.store.EnsureDirectory(ctx, filepath.ToSlash(filepath.Dir(write.Path))); err != nil {
				return err
			}
		}
	}
	return p.checkRoots(ctx)
}

func (p *MachineKeep) checkLegacyRetired(ctx context.Context, pointer initPointer, plan initTransaction) error {
	if !plan.MachineLegacy || pointer.ID != p.before.NormalizationID {
		return safeio.ErrChanged
	}
	target := retiredLegacyPath(pointer.ID)
	directory, err := p.store.OpenDirectory(target)
	if err != nil {
		return err
	}
	defer directory.Close()
	id, err := safeio.DirectoryIdentity(directory)
	if err != nil || id != p.before.LegacyNativeID {
		return errors.Join(safeio.ErrChanged, err)
	}
	tree, err := captureLegacyTree(ctx, p.store, target)
	if err != nil || legacyTreeDigest(tree) != p.before.LegacyTreeSHA256 {
		return errors.Join(safeio.ErrChanged, err)
	}
	classified, err := classifyAtStore(ctx, p.store, p.home)
	if err != nil || classified.Status != "canonical" || classified.ProjectID != p.before.MigratedProjectID {
		return errors.Join(safeio.ErrChanged, err)
	}
	return p.checkRoots(ctx)
}

func (p *MachineKeep) isLegacyRecoveryShell(plan initTransaction) bool {
	return p.IsLegacyMigration() && plan.MachineLegacy && len(plan.Operations) == 0 &&
		plan.MachineBefore != nil && *plan.MachineBefore == p.beforeProof
}

// An interruption can leave a privately prepared canonical directory before
// any of the migration files have been authorized. Record that empty business
// rollback so the next preflight recognizes the same shell.
func (p *MachineKeep) recoverLegacyShell(ctx context.Context, pointer initPointer, plan initTransaction) error {
	if !p.IsLegacyMigration() || p.canonical == nil || p.before.CanonicalNativeID != "" {
		return nil
	}
	if p.releaseMigration == nil {
		var err error
		p.releaseMigration, err = p.store.Lock(ctx, ".tenetora.migration.lock")
		if err != nil {
			return err
		}
	}
	checkShell := func() error {
		if err := errors.Join(p.checkRoots(ctx), p.checkControl(ctx)); err != nil {
			return err
		}
		current, err := canonicalMigrationSnapshotAt(ctx, p.store)
		if err != nil {
			return err
		}
		for _, entry := range current.Entries {
			if !entry.Mode.IsDir() && entry.Path != canonicalIgnore {
				return safeio.ErrChanged
			}
		}
		return nil
	}
	if err := checkShell(); err != nil {
		return err
	}
	if !p.isLegacyRecoveryShell(plan) {
		ignore, mode, exists, err := readInitVersion(p.store, canonicalIgnore)
		if err != nil {
			return err
		}
		if exists {
			work := p.privacyPreparation
			if work == nil || work.After.SHA != digest(ignore) || p.store.CheckPublication(ctx, work.After) != nil {
				return safeio.ErrChanged
			}
		} else if err := ensureInitPrivacyVersion(ctx, p.store, ignore, mode, false); err != nil {
			return err
		}
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, p.store.Path(), stateformat.Directory); err != nil {
		return err
	}
	if p.releaseInit == nil {
		var err error
		p.releaseInit, err = p.store.Lock(ctx, initTransactions+"/.init.lock")
		if err != nil {
			return err
		}
	}
	if _, err := history.RecoverKnownView(ctx, p.store); err != nil {
		return err
	}
	if _, err := p.store.RecoverFixed(ctx, initCurrent); err != nil {
		return err
	}
	current, saved, _, err := loadInitTransaction(ctx, p.store)
	if err != nil || current != pointer {
		return errors.Join(safeio.ErrChanged, err)
	}
	if !p.isLegacyRecoveryShell(saved) {
		id, err := initIdentifier()
		if err != nil {
			return err
		}
		_, err = applyInitWritesWithMachine(ctx, p.store, id, nil, nil, &p.beforeProof, true, func(map[string]string) error {
			return checkShell()
		}, nil)
		if err != nil {
			return err
		}
		current, saved, _, err = loadInitTransaction(ctx, p.store)
		if err != nil || current.ID != id || !p.isLegacyRecoveryShell(saved) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	if current.State == "rolled-back" {
		return nil
	}
	if current.State != "applying" {
		return safeio.ErrChanged
	}
	return finishInitTransaction(ctx, p.store, current, "rolled-back", checkShell)
}

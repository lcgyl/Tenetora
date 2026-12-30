package governance

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const canonicalIgnore = Canonical + "/.gitignore"

// PrepareMachineIgnore gives the canonical governance transaction sole
// ownership of a policy file shared with the upgrade's Hook participant.
func (p *MachineKeep) PrepareMachineIgnore(ctx context.Context, rules []string) error {
	if p.IsLegacyMigration() {
		return safeio.ErrChanged
	}
	if err := p.Check(ctx); err != nil {
		return err
	}
	for n := range p.writes {
		if p.writes[n].Path == canonicalIgnore {
			p.writes[n].After = appendPrivateAdapterRules(p.writes[n].After, rules)
			return nil
		}
	}
	ignore, mode, exists, err := readInitVersion(p.store, canonicalIgnore)
	if err != nil {
		return err
	}
	after := appendPrivateAdapterRules(ignore, rules)
	if bytes.Equal(after, ignore) {
		return nil
	}
	if !exists {
		mode = 0600
	}
	write := initWrite{Path: canonicalIgnore, Before: ignore, BeforePresent: exists, After: after, AfterMode: mode}
	if exists {
		write.BeforeMode = mode
	}
	writes := append(slices.Clone(p.writes), write)
	sortMigrationWrites(writes)
	if !p.NeedsNormalization() {
		writes, err = p.planNormalization(ctx, writes)
		if err != nil {
			return err
		}
	}
	p.writes = writes
	return nil
}

// MachinePrivacyPreparation is recorded in the machine journal before the
// project's private-state ignore policy is published.
type MachinePrivacyPreparation struct {
	Before *safeio.PublicationProof `json:"before,omitempty"`
	After  safeio.PublicationProof  `json:"after"`
}

func (p *MachineKeep) planNormalization(ctx context.Context, writes []initWrite) ([]initWrite, error) {
	pointer, _, _, err := inspectInitTransaction(ctx, p.store)
	if err != nil {
		return nil, err
	}
	p.before.PriorInitID, p.before.PriorInitEvent = pointer.ID, pointer.EventID
	p.before.NormalizationID, err = initIdentifier()
	if err != nil {
		return nil, err
	}
	var originalIgnore []byte
	for _, file := range p.snapshot.Files {
		if Canonical+"/"+file.Path == canonicalIgnore {
			originalIgnore = file.Raw
			break
		}
	}
	if privacy := initPrivacyContent(originalIgnore); !bytes.Equal(privacy, originalIgnore) {
		p.before.PrivacySHA256 = digest(privacy)
	}
	p.outerIgnore, err = migrationOuterIgnoreInputs(p.store)
	if err != nil {
		return nil, err
	}
	// The root ignore is an explicit, independently checked privacy input.
	if err := preserveMigratedSkillPrivacyWithExclude(ctx, p.store, &writes, []string{canonicalIgnore}, p.machineGitPolicyPath(), &p.privacyIndex); err != nil {
		return nil, err
	}
	report := []MigrationRewrite{}
	for _, file := range p.snapshot.Files {
		if err := appendMigrationRewrite(&report, file); err != nil {
			return nil, err
		}
	}
	for i := range writes {
		if writes[i].Path == Canonical+"/manifest.json" {
			writes[i].MigrationReport = report
		}
	}
	return writes, nil
}

func (p *MachineKeep) NeedsNormalization() bool { return p.before.NormalizationID != "" }

func (p *MachineKeep) bindControl(ctx context.Context, control *safeio.Store, proof safeio.PublicationProof) ([]byte, error) {
	raw, input, err := control.SelectPublicationInput(ctx, proof, proof.Path, 16*strictjson.MaxBytes)
	if err != nil {
		return nil, err
	}
	p.control, p.beforeProof, p.controlInput = control, proof, input
	return raw, nil
}

func (p *MachineKeep) checkControl(ctx context.Context) error {
	if p.control == nil || p.controlInput == nil {
		return safeio.ErrChanged
	}
	return errors.Join(p.controlInput.Check(ctx, p.control, p.beforeProof.Path), p.control.CheckPublication(ctx, p.beforeProof))
}

func (p *MachineKeep) checkRoots(ctx context.Context) error {
	if err := p.root.CheckDirectory(ctx, p.store, "."); err != nil {
		return err
	}
	if p.canonical == nil && p.IsLegacyMigration() {
		if _, err := p.store.EntryKind(Canonical); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return safeio.ErrChanged
	}
	return p.canonical.CheckDirectory(ctx, p.store, Canonical)
}

func (p *MachineKeep) BindNormalizationControl(ctx context.Context, control *safeio.Store, proof safeio.PublicationProof) error {
	if !p.NeedsNormalization() {
		return safeio.ErrChanged
	}
	if p.controlInput != nil {
		if p.control != control || p.beforeProof != proof {
			return safeio.ErrChanged
		}
		return p.checkControl(ctx)
	}
	want, err := p.EncodeBefore()
	if err != nil {
		return err
	}
	raw, err := p.bindControl(ctx, control, proof)
	if err != nil || !bytes.Equal(raw, want) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return nil
}

// ApplyNormalization prepares the existing initialization transaction under
// the machine's exact Before. The machine terminal determines its outcome.
func (p *MachineKeep) ApplyNormalization(ctx context.Context, control *safeio.Store, proof safeio.PublicationProof, recordPrivacy func(MachinePrivacyPreparation) error) (bool, error) {
	if !p.NeedsNormalization() {
		return false, p.Check(ctx)
	}
	if err := p.BindNormalizationControl(ctx, control, proof); err != nil {
		return false, err
	}
	var err error
	p.releaseMigration, err = p.store.Lock(ctx, ".tenetora.migration.lock")
	if err != nil {
		return false, err
	}
	var backup *safeio.Store
	var backupPath string
	if p.IsLegacyMigration() {
		if p.preparedCanonicalID == "" {
			return false, safeio.ErrChanged
		}
		if err := p.checkLegacySource(ctx); err != nil {
			return false, err
		}
		if err := p.checkLegacyAdapters(ctx, nil); err != nil {
			return false, err
		}
		backup, backupPath, err = p.prepareLegacyBackup(ctx)
		if err != nil {
			return false, err
		}
		p.legacyPlan.backup, p.legacyPlan.backupPath = backup, backupPath
		if err := p.prepareLegacyGitPrivacy(ctx, recordPrivacy); err != nil {
			return false, err
		}
	} else if err := p.Check(ctx); err != nil {
		return false, err
	}
	ignore, mode, exists, err := readInitVersion(p.store, canonicalIgnore)
	if err != nil || !utf8.Valid(ignore) {
		return false, errors.Join(errors.New("invalid original governance ignore"), err)
	}
	// Reuse the original privacy preparation. This append is retained while
	// the project contains native recovery data, including after compensation.
	privacy := initPrivacyContent(ignore)
	if !bytes.Equal(privacy, ignore) {
		if !exists {
			mode = 0600
		}
		if err := p.preparePrivacy(ctx, canonicalIgnore, ignore, privacy, mode, exists, recordPrivacy); err != nil {
			return false, err
		}
	}
	if err := source.VerifyLifecyclePrivateStorage(ctx, p.store.Path(), stateformat.Directory); err != nil {
		return false, err
	}
	p.releaseInit, err = p.store.Lock(ctx, initTransactions+"/.init.lock")
	if err != nil {
		return false, err
	}
	prior, _, _, err := inspectInitTransaction(ctx, p.store)
	if err != nil || prior.ID != p.before.PriorInitID || prior.EventID != p.before.PriorInitEvent {
		return false, errors.Join(safeio.ErrChanged, err)
	}
	working, err := canonicalMigrationSnapshotAt(ctx, p.store)
	if err != nil {
		return false, err
	}
	preparation := map[string]string{canonicalIgnore: digest(privacy)}
	if !slices.ContainsFunc(p.snapshot.Entries, func(e treeEntry) bool { return e.Path == Canonical+"/state" }) {
		preparation[Canonical+"/state"] = ""
	}
	if !sameNormalizationSnapshot(p.snapshot, working, preparation) {
		return false, safeio.ErrChanged
	}
	if p.IsLegacyMigration() {
		if err := p.prepareLegacyDirectories(ctx); err != nil {
			return false, err
		}
		working, err = canonicalMigrationSnapshotAt(ctx, p.store)
		if err != nil {
			return false, err
		}
	}
	raw, selectedPrivacy, err := p.store.SelectInput(ctx, canonicalIgnore, maxInitFileBytes, safeio.InputAuthored)
	if err != nil {
		return false, err
	}
	p.preparedPrivacy, p.preparedSnapshot = selectedPrivacy, working
	if !bytes.Equal(privacy, raw) {
		return false, safeio.ErrChanged
	}
	if p.privacyPreparation != nil {
		selected, err := selectedPrivacy.Facts()
		if err != nil || selected.NativeID != p.privacyPreparation.After.FileID {
			return false, errors.Join(safeio.ErrChanged, err)
		}
	}
	ctx = p.privateAdapterArtifactContext(ctx)
	writes := slices.Clone(p.writes)
	for i := range writes {
		w := &writes[i]
		if w.Path == canonicalIgnore {
			w.Before, w.BeforePresent, w.BeforeMode = privacy, true, mode
			w.After, w.AfterMode = initPrivacyContent(w.After), mode
		}
		if !w.BeforePresent {
			continue
		}
		v := p.inputVersion(w.Path)
		if w.Path == canonicalIgnore {
			v = selectedPrivacy
		} else if w.Path == legacyGitExclude && p.gitPrivacyInput != nil {
			v = p.gitPrivacyInput
		}
		if v == nil {
			return false, safeio.ErrChanged
		}
		anchor, e := p.store.AnchorInput(ctx, w.Path, digest(w.Before), w.BeforeMode, v)
		if e != nil {
			return false, e
		}
		if err := p.checkNormalizationAnchorPrivacy(ctx, w.Path, anchor); err != nil {
			_ = p.store.CleanupPublication(context.WithoutCancel(ctx), anchor)
			return false, err
		}
		w.BeforePublication = &anchor
	}
	fence := func(own map[string]string) error {
		return p.checkNormalizationInputs(ctx, own)
	}
	_, err = applyInitWritesWithMachine(ctx, p.store, p.before.NormalizationID, writes, nil, &proof, p.IsLegacyMigration(), fence, nil)
	p.normalizationPrepared = err == nil
	return err == nil, err
}

func (p *MachineKeep) checkNormalizationAnchorPrivacy(ctx context.Context, name string, anchor safeio.PublicationProof) error {
	if p.IsLegacyMigration() && !strings.HasPrefix(name, Canonical+"/") {
		if name == ".git/info/exclude" {
			metadata, err := source.ProjectRepositoryExclude(ctx, p.store.Path())
			if err != nil || metadata != filepath.Join(p.store.Path(), filepath.FromSlash(name)) {
				return errors.Join(safeio.ErrChanged, err)
			}
			return p.checkMachineGitPolicy(ctx)
		}
		private, err := source.LifecyclePrivacy(ctx, p.store.Path(), []string{name})
		if err != nil || !private[name] {
			return err
		}
	}
	return source.VerifyLifecyclePrivateFiles(ctx, p.store.Path(), []string{anchor.Anchor, anchor.Temporary})
}

// CheckMigratedGitPolicy verifies the merged publication for a different
// project participant sharing this repository. Its normal input checker
// verifies the old version until the legacy owner has prepared its changes.
func (p *MachineKeep) CheckMigratedGitPolicy(ctx context.Context) (bool, error) {
	if !p.migratesGitPolicy || !p.normalizationPrepared {
		return false, nil
	}
	pointer, plan, err := p.normalizationPlan(ctx)
	if err != nil || pointer.ID != p.before.NormalizationID || pointer.State != "applying" {
		return false, errors.Join(safeio.ErrChanged, err)
	}
	for _, operation := range plan.Operations {
		if operation.Path != ".git/info/exclude" {
			continue
		}
		proofs, err := initPublicationProofs(ctx, p.store, pointer, plan)
		if err != nil {
			return false, err
		}
		proof, ok := proofs[operation.Index]
		if !ok {
			return false, safeio.ErrChanged
		}
		return true, p.store.CheckPublication(ctx, proof)
	}
	return false, nil
}

func (p *MachineKeep) preparePrivacy(ctx context.Context, name string, before, after []byte, mode fs.FileMode, exists bool, record func(MachinePrivacyPreparation) error) (returned error) {
	expected, slot := p.privacySlot(name)
	if slot == nil || record == nil || expected != digest(after) {
		return safeio.ErrChanged
	}
	work := MachinePrivacyPreparation{}
	selected := p.inputVersion(name)
	if exists {
		original, err := p.store.AnchorInput(ctx, name, digest(before), mode, selected)
		if err != nil {
			return err
		}
		work.Before = &original
		defer func() {
			if *slot == nil {
				returned = errors.Join(returned, p.store.CleanupPublication(context.WithoutCancel(ctx), original))
			}
		}()
	}
	authorize := func(proof safeio.PublicationProof) error {
		work.After = proof
		if err := p.validatePrivacyPreparation(work); err != nil {
			return err
		}
		if err := record(work); err != nil {
			// The journal append may have issued an immutable progress
			// record before returning an error. Retain the exact proof.
			*slot = &work
			return safeio.RetainIssuedPublication(proof, err)
		}
		*slot = &work
		return nil
	}
	if exists {
		return p.store.ReplaceInput(ctx, name, digest(before), mode, selected, after, mode, maxInitFileBytes, authorize)
	}
	return p.store.PublishModeContext(ctx, name, after, mode, authorize)
}

func (p *MachineKeep) privacySlot(name string) (string, **MachinePrivacyPreparation) {
	switch name {
	case canonicalIgnore:
		return p.before.PrivacySHA256, &p.privacyPreparation
	case legacyGitExclude:
		return p.before.GitPrivacySHA256, &p.gitPrivacyPreparation
	}
	return "", nil
}

func (p *MachineKeep) validatePrivacyPreparation(work MachinePrivacyPreparation) error {
	after := work.After
	expected, slot := p.privacySlot(after.Path)
	parent := p.before.CanonicalNativeID
	if p.IsLegacyMigration() {
		parent = p.preparedCanonicalID
	}
	if slot == nil || expected == "" || after.SHA != expected || after.Root != p.before.RootSHA256 ||
		after.Path == canonicalIgnore && after.ParentID != parent {
		return safeio.ErrChanged
	}
	for _, input := range p.before.Inputs {
		if input.Path == after.Path {
			b := work.Before
			if b == nil || b.Path != after.Path || b.Root != after.Root || b.ParentID != after.ParentID ||
				b.FileID != input.NativeID || b.SHA != input.SHA256 || b.Mode != input.Mode || after.Mode != b.Mode {
				return safeio.ErrChanged
			}
			return nil
		}
	}
	if work.Before != nil || after.Mode != 0600 {
		return safeio.ErrChanged
	}
	return nil
}

func (p *MachineKeep) recoverPrivacyPreparation(ctx context.Context, name string) error {
	_, slot := p.privacySlot(name)
	work := *slot
	if work != nil && work.Before != nil && p.releaseMigration != nil {
		_, err := p.store.RecoverFixedPublication(ctx, *work.Before, work.After)
		return err
	}
	// This ordinary read also refuses a pending fixed record before opening
	// the target. Without a replacement proof we cannot settle such a record.
	input, err := p.store.OpenReadFile(name, maxInitFileBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending) {
			return nil
		}
		return err
	}
	return input.Close()
}

func (p *MachineKeep) cleanupPrivacyPreparation(ctx context.Context) error {
	for _, work := range []*MachinePrivacyPreparation{p.privacyPreparation, p.gitPrivacyPreparation} {
		if work == nil {
			continue
		}
		if err := p.store.CleanupPublication(ctx, work.After); err != nil {
			return err
		}
		if work.Before != nil {
			if err := p.store.CleanupPublication(ctx, *work.Before); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *MachineKeep) checkNormalizationInputs(ctx context.Context, own map[string]string) error {
	if err := errors.Join(p.checkControl(ctx), p.checkRoots(ctx), p.checkMachineGitPolicy(ctx)); err != nil {
		return err
	}
	if p.IsLegacyMigration() {
		if err := errors.Join(p.checkLegacySource(ctx), p.checkLegacyAdapters(ctx, own), p.checkLegacyCarrierPrivacy(ctx),
			verifyLegacyBackup(ctx, p.legacyPlan.backup, p.legacyPlan.backupPath, p.legacyPlan.tree, p.legacyPlan.adapters)); err != nil {
			return err
		}
	} else if err := errors.Join(p.checkClassification(ctx), checkMigrationOuterIgnoreWithExclude(p.store, p.outerIgnore, p.machineGitPolicyPath()),
		source.ValidateLifecyclePrivacyIndex(ctx, p.store.Path(), p.privacyIndex)); err != nil {
		return err
	}
	current, err := canonicalMigrationSnapshotAt(ctx, p.store)
	if err != nil || !sameNormalizationSnapshot(p.preparedSnapshot, current, own) {
		return errors.Join(safeio.ErrChanged, err)
	}
	if _, changed := own[canonicalIgnore]; !changed {
		if err := p.preparedPrivacy.Check(ctx, p.store, canonicalIgnore); err != nil {
			return err
		}
	}
	for _, input := range p.inputs {
		if _, changed := own[input.path]; input.path != canonicalIgnore && !changed &&
			(input.path != legacyGitExclude || p.gitPrivacyInput == nil) {
			if err := input.version.Check(ctx, p.store, input.path); err != nil {
				return err
			}
		}
	}
	return errors.Join(p.checkRoots(ctx), source.VerifyLifecyclePrivateStorage(ctx, p.store.Path(), stateformat.Directory))
}

func (p *MachineKeep) inputVersion(name string) *safeio.InputVersion {
	for _, input := range p.inputs {
		if input.path == name {
			return input.version
		}
	}
	return nil
}

func sameNormalizationSnapshot(before, after canonicalMigrationSnapshot, changed map[string]string) bool {
	originalEntries := slices.DeleteFunc(slices.Clone(before.Entries), func(e treeEntry) bool { _, ok := changed[e.Path]; return ok })
	currentEntries := slices.DeleteFunc(slices.Clone(after.Entries), func(e treeEntry) bool { _, ok := changed[e.Path]; return ok })
	// The snapshot omits an empty state container. Publishing the first
	// planned state file makes that already prepared directory visible.
	const state = Canonical + "/state"
	stateWrite := false
	for name := range changed {
		if strings.HasPrefix(name, state+"/") {
			stateWrite = true
			break
		}
	}
	if stateWrite && !slices.ContainsFunc(originalEntries, func(e treeEntry) bool { return e.Path == state }) &&
		!slices.ContainsFunc(currentEntries, func(e treeEntry) bool { return strings.HasPrefix(e.Path, state+"/") }) {
		currentEntries = slices.DeleteFunc(currentEntries, func(e treeEntry) bool { return e.Path == state && e.Mode.IsDir() })
	}
	if !slices.Equal(originalEntries, currentEntries) {
		return false
	}
	current := map[string]legacyFile{}
	for _, file := range after.Files {
		current[Canonical+"/"+file.Path] = file
	}
	for _, file := range before.Files {
		name := Canonical + "/" + file.Path
		if _, modified := changed[name]; modified {
			continue
		}
		got, ok := current[name]
		if !ok || got.Mode != file.Mode || !bytes.Equal(got.Raw, file.Raw) {
			return false
		}
	}
	return true
}

// CheckNormalization verifies the exact prepared files before the machine
// commits. A pending initialization record is expected only for this Before.
func (p *MachineKeep) CheckNormalization(ctx context.Context) error {
	pointer, plan, err := p.normalizationPlan(ctx)
	if err != nil || pointer.ID != p.before.NormalizationID || pointer.State != "applying" {
		return errors.Join(safeio.ErrChanged, err)
	}
	if err := p.checkPreparedNormalization(ctx, pointer, plan); err != nil {
		return err
	}
	changed := map[string]string{}
	for _, op := range plan.Operations {
		changed[op.Path] = op.AfterSHA
	}
	return p.checkNormalizationInputs(ctx, changed)
}

func (p *MachineKeep) normalizationPlan(ctx context.Context) (initPointer, initTransaction, error) {
	if err := errors.Join(p.checkControl(ctx), p.checkRoots(ctx)); err != nil {
		return initPointer{}, initTransaction{}, err
	}
	pointer, plan, _, err := inspectInitTransaction(ctx, p.store)
	if err != nil {
		return pointer, plan, err
	}
	if pointer.ID == p.before.NormalizationID {
		if plan.MachineBefore == nil || *plan.MachineBefore != p.beforeProof || plan.MachineLegacy != p.IsLegacyMigration() {
			return pointer, plan, safeio.ErrChanged
		}
		original := map[string]MachineKeepInput{}
		for _, input := range p.before.Inputs {
			original[input.Path] = input
		}
		for _, op := range plan.Operations {
			if op.BeforePresent && op.Path != canonicalIgnore {
				if op.Path == legacyGitExclude && p.gitPrivacyPreparation != nil {
					proof := p.gitPrivacyPreparation.After
					if op.BeforePublication.FileID != proof.FileID || op.BeforeSHA != proof.SHA || op.BeforeMode != proof.Mode {
						return pointer, plan, safeio.ErrChanged
					}
					continue
				}
				before := original[op.Path]
				if op.BeforePublication.FileID != before.NativeID || op.BeforeSHA != before.SHA256 || op.BeforeMode != before.Mode {
					return pointer, plan, safeio.ErrChanged
				}
			}
		}
	} else if !p.isLegacyRecoveryShell(plan) && (pointer.ID != p.before.PriorInitID || pointer.EventID != p.before.PriorInitEvent) {
		return pointer, plan, safeio.ErrChanged
	}
	return pointer, plan, nil
}

func (p *MachineKeep) historicalNormalization(ctx context.Context, state string) (initPointer, initTransaction, error) {
	if err := errors.Join(p.checkControl(ctx), p.checkRoots(ctx)); err != nil {
		return initPointer{}, initTransaction{}, err
	}
	pointer, plan, _, err := loadInitTransactionMode(ctx, p.store, false, p.before.NormalizationID)
	if err != nil || pointer.ID != p.before.NormalizationID || pointer.State != state ||
		plan.MachineBefore == nil || *plan.MachineBefore != p.beforeProof || plan.MachineLegacy != p.IsLegacyMigration() {
		return pointer, plan, errors.Join(safeio.ErrChanged, err)
	}
	return pointer, plan, nil
}

func (p *MachineKeep) checkPreparedNormalization(ctx context.Context, pointer initPointer, plan initTransaction) error {
	proofs, err := initPublicationProofs(ctx, p.store, pointer, plan)
	if err != nil {
		return err
	}
	return p.checkNormalizationPublications(ctx, plan, proofs)
}

func (p *MachineKeep) checkNormalizationPublications(ctx context.Context, plan initTransaction, proofs map[int]safeio.PublicationProof) error {
	for _, op := range plan.Operations {
		proof, ok := proofs[op.Index]
		if !ok {
			return safeio.ErrChanged
		}
		if op.Delete {
			if _, err := p.store.EntryKind(op.Path); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(safeio.ErrChanged, err)
			}
			if err := p.store.CheckPublicationFile(ctx, proof, proof.Anchor); err != nil {
				return err
			}
		} else if err := p.store.CheckPublication(ctx, proof); err != nil {
			return err
		}
	}
	return p.checkRoots(ctx)
}

func OpenMachineNormalizationRecovery(ctx context.Context, root, status, home string, control *safeio.Store, proof safeio.PublicationProof, preparations []MachinePrivacyPreparation, canonicalID string) (*MachineKeep, error) {
	return openMachineNormalizationRecovery(ctx, root, status, home, control, proof, preparations, canonicalID, true)
}

func openMachineNormalizationRecovery(ctx context.Context, root, status, home string, control *safeio.Store, proof safeio.PublicationProof, preparations []MachinePrivacyPreparation, canonicalID string, lock bool) (out *MachineKeep, returned error) {
	raw, input, err := control.SelectPublicationInput(ctx, proof, proof.Path, 16*strictjson.MaxBytes)
	if err != nil {
		return nil, err
	}
	before, err := DecodeMachineKeepBefore(raw, root, status)
	if err != nil || before.NormalizationID == "" {
		return nil, errors.Join(safeio.ErrChanged, err, input.Close())
	}
	p := &MachineKeep{before: before, home: home, control: control, beforeProof: proof, controlInput: input, preparedCanonicalID: canonicalID}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, p.Close())
		}
	}()
	p.store, err = openClassificationRoot(root)
	if err != nil {
		return nil, err
	}
	if p.IsLegacyMigration() {
		if before.CanonicalNativeID != "" && canonicalID != "" && before.CanonicalNativeID != canonicalID {
			return nil, safeio.ErrChanged
		}
		if canonicalID == "" {
			canonicalID = before.CanonicalNativeID
		}
	} else if canonicalID != "" {
		return nil, safeio.ErrChanged
	} else {
		canonicalID = before.CanonicalNativeID
	}
	for _, privacy := range preparations {
		if err := p.validatePrivacyPreparation(privacy); err != nil {
			return nil, err
		}
		_, slot := p.privacySlot(privacy.After.Path)
		if *slot != nil {
			return nil, safeio.ErrChanged
		}
		*slot = &privacy
	}
	for name, expected := range map[string]string{".": before.RootNativeID, Canonical: canonicalID} {
		if name == Canonical && expected == "" {
			if _, err := p.store.EntryKind(name); !errors.Is(err, fs.ErrNotExist) {
				return nil, errors.Join(safeio.ErrChanged, err)
			}
			continue
		}
		v, e := p.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
		if e != nil {
			return nil, e
		}
		if name == "." {
			p.root = v
		} else {
			p.canonical = v
		}
		facts, e := v.Facts()
		if e != nil || facts.NativeID != expected {
			return nil, errors.Join(safeio.ErrChanged, e)
		}
	}
	if !lock {
		return p, nil
	}
	p.releaseMigration, err = p.store.LockExisting(ctx, ".tenetora.migration.lock")
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.releaseInit, err = p.store.LockExisting(ctx, initTransactions+"/.init.lock")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return p, nil
}

func (p *MachineKeep) CompensateNormalization(ctx context.Context) (bool, error) {
	if !p.NeedsNormalization() || p.controlInput == nil {
		return false, nil
	}
	ctx = p.privateAdapterArtifactContext(ctx)
	pointer, plan, err := p.normalizationPlan(ctx)
	if errors.Is(err, safeio.ErrChanged) && pointer.ID != "" && pointer.ID != p.before.NormalizationID && p.releaseInit != nil {
		historical, original, historyErr := p.historicalNormalization(ctx, "rolled-back")
		if historyErr == nil {
			return true, p.cleanupNormalization(ctx, historical, original)
		}
	}
	if err != nil || pointer.ID != p.before.NormalizationID {
		if err != nil {
			return false, err
		}
		if err := p.recoverPrivacyPreparation(ctx, canonicalIgnore); err != nil {
			return false, err
		}
		if p.before.GitPrivacySHA256 != "" {
			if err := p.recoverPrivacyPreparation(ctx, legacyGitExclude); err != nil {
				return false, err
			}
		}
		if err := p.recoverLegacyShell(ctx, pointer, plan); err != nil {
			return false, err
		}
		return false, p.cleanupPrivacyPreparation(ctx)
	}
	if p.releaseInit == nil || pointer.State == "applied" {
		return false, safeio.ErrChanged
	}
	if pointer.State == "rolled-back" {
		return true, p.cleanupNormalization(ctx, pointer, plan)
	}
	if _, err := history.RecoverKnownView(ctx, p.store); err != nil {
		return false, err
	}
	proofs, err := initPublicationProofs(ctx, p.store, pointer, plan)
	if err != nil {
		return false, err
	}
	for _, op := range plan.Operations {
		if proof, exists := proofs[op.Index]; exists && op.BeforePublication != nil {
			if _, err := p.store.RecoverFixedPublication(ctx, *op.BeforePublication, proof); err != nil {
				// A previous recovery may itself have started restoring the
				// original anchored version. Authenticate that exact direction.
				if _, reverseErr := p.store.RecoverFixedPublication(ctx, proof, *op.BeforePublication); reverseErr != nil {
					return false, errors.Join(err, reverseErr)
				}
			}
		}
	}
	if _, err := p.store.RecoverFixed(ctx, initCurrent); err != nil {
		return false, err
	}
	if _, _, _, err := loadInitTransaction(ctx, p.store); err != nil {
		return false, err
	}
	if err := rollbackInitTransaction(ctx, p.store, pointer, plan); err != nil {
		return true, err
	}
	return true, p.cleanupNormalization(ctx, pointer, plan)
}

// FinalizeNormalization records the project terminal only after the machine's
// original control record is independently verified by its coordinator.
func (p *MachineKeep) FinalizeNormalization(ctx context.Context) error {
	if !p.NeedsNormalization() {
		return nil
	}
	pointer, plan, err := p.normalizationPlan(ctx)
	if errors.Is(err, safeio.ErrChanged) && pointer.ID != "" && pointer.ID != p.before.NormalizationID && p.releaseInit != nil {
		historical, original, historyErr := p.historicalNormalization(ctx, "applied")
		if historyErr == nil {
			if p.IsLegacyMigration() {
				if err := p.checkLegacyRetired(ctx, historical, original); err != nil {
					return err
				}
			}
			return p.cleanupNormalization(ctx, historical, original)
		}
	}
	if err != nil || p.releaseInit == nil || pointer.ID != p.before.NormalizationID {
		return errors.Join(safeio.ErrChanged, err)
	}
	if p.IsLegacyMigration() {
		if err := p.verifyLegacyRetirementBackup(ctx); err != nil {
			return err
		}
	}
	if pointer.State == "applying" || pointer.State == "applied" {
		if _, err := history.RecoverKnownView(ctx, p.store); err != nil {
			return err
		}
		if _, err := p.store.RecoverFixed(ctx, initCurrent); err != nil {
			return err
		}
		if _, _, _, err := loadInitTransaction(ctx, p.store); err != nil {
			return err
		}
	}
	if pointer.State == "applying" {
		proofs, err := initPublicationProofs(ctx, p.store, pointer, plan)
		if err != nil {
			return err
		}
		if err := finishInitTransaction(ctx, p.store, pointer, "applied", func() error {
			return p.checkNormalizationPublications(ctx, plan, proofs)
		}); err != nil {
			return err
		}
		pointer.State = "applied"
	} else if pointer.State != "applied" {
		return safeio.ErrChanged
	}
	if p.IsLegacyMigration() {
		if _, err := recoverLegacyRetirementBound(ctx, p.store, nil, func() error { return p.verifyLegacyRetirementBackup(ctx) }, &p.before.LegacySource); err != nil {
			return err
		}
		if err := p.checkLegacyRetired(ctx, pointer, plan); err != nil {
			return err
		}
	}
	return p.cleanupNormalization(ctx, pointer, plan)
}

func (p *MachineKeep) cleanupNormalization(ctx context.Context, pointer initPointer, plan initTransaction) error {
	if err := cleanupInitPublications(ctx, p.store, pointer, plan, pointer.State == "applied"); err != nil {
		return err
	}
	for _, op := range plan.Operations {
		if op.BeforePublication != nil {
			if err := p.store.CleanupPublication(ctx, *op.BeforePublication); err != nil {
				return err
			}
		}
	}
	return p.cleanupPrivacyPreparation(ctx)
}

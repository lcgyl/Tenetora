package governance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// ErrMachineNormalizationRequired distinguishes a canonical project which needs
// the original operational-reference migration from a proven current project.
// A caller must not turn this error into a validated keep or silently skip it.
var ErrMachineNormalizationRequired = errors.New("canonical governance requires operational normalization; machine normalization participant is not implemented")

const machineKeepFormat = "tenetora-go-machine-governance-keep-v1"

// MachineKeepBefore contains observations only. Decoding it never reconstructs
// a retained selection or grants authority to overwrite project governance.
type MachineKeepBefore struct {
	Format             string                        `json:"format"`
	RootSHA256         string                        `json:"root_sha256"`
	RootNativeID       string                        `json:"root_native_id"`
	CanonicalNativeID  string                        `json:"canonical_native_id"`
	Classification     Classification                `json:"classification"`
	InventorySHA256    string                        `json:"inventory_sha256"`
	Inputs             []MachineKeepInput            `json:"inputs"`
	NormalizationID    string                        `json:"normalization_id,omitempty"`
	PrivacySHA256      string                        `json:"privacy_sha256,omitempty"`
	GitPrivacySHA256   string                        `json:"git_privacy_sha256,omitempty"`
	PrivateAdapters    []string                      `json:"private_adapters,omitempty"`
	PriorInitID        string                        `json:"prior_init_id,omitempty"`
	PriorInitEvent     string                        `json:"prior_init_event,omitempty"`
	LegacyNativeID     string                        `json:"legacy_native_id,omitempty"`
	LegacySource       safeio.LegacyRetirementSource `json:"legacy_source,omitempty,omitzero"`
	LegacyTreeSHA256   string                        `json:"legacy_tree_sha256,omitempty"`
	LegacyBackupSHA256 string                        `json:"legacy_backup_sha256,omitempty"`
	MigratedProjectID  string                        `json:"migrated_project_id,omitempty"`
}

type MachineKeepInput struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	NativeID string `json:"native_id"`
	Mode     uint32 `json:"mode"`
}

type machineKeepInput struct {
	path    string
	version *safeio.InputVersion
}

// MachineGitPolicy describes the Git exclude selected by the machine
// coordinator. A separate participant must keep its exact version fenced.
type MachineGitPolicy struct {
	Path         string
	Rules        []source.LifecycleExclude
	CreationMode fs.FileMode
	Check        func(context.Context, bool) error
}

// MachineKeep retains canonical governance inputs across machine waits.
// When the original plan requires normalization, the same selection drives
// the machine-owned project transaction.
type MachineKeep struct {
	mu                            sync.Mutex
	store                         *safeio.Store
	home                          string
	root                          *safeio.MetadataVersion
	canonical                     *safeio.MetadataVersion
	legacy                        *safeio.MetadataVersion
	snapshot                      canonicalMigrationSnapshot
	preparedSnapshot              canonicalMigrationSnapshot
	preparedPrivacy               *safeio.InputVersion
	privacyPreparation            *MachinePrivacyPreparation
	gitPrivacyPreparation         *MachinePrivacyPreparation
	gitPrivacyInput               *safeio.InputVersion
	preparedCanonicalID           string
	legacyPlan                    *ownedLegacyPlan
	gitPolicy                     *MachineGitPolicy
	migratesGitPolicy             bool
	normalizationPrepared         bool
	inputs                        []machineKeepInput
	before                        MachineKeepBefore
	writes                        []initWrite
	outerIgnore                   []legacyFile
	privacyIndex                  source.LifecyclePrivacyIndex
	beforeProof                   safeio.PublicationProof
	control                       *safeio.Store
	controlInput                  *safeio.InputVersion
	releaseMigration, releaseInit func() error
	closed                        bool
}

func (*MachineKeep) String() string   { return "machine governance keep (sealed)" }
func (*MachineKeep) GoString() string { return "machine governance keep (sealed)" }

// CaptureMachineKeep is entirely read-only, including on rejected input. It
// reuses the canonical migration planner to establish that keep is truthful.
func CaptureMachineKeep(ctx context.Context, root, home string, now time.Time) (out *MachineKeep, returned error) {
	return captureMachineGovernance(ctx, root, home, now, false, nil)
}

func CaptureMachineGovernance(ctx context.Context, root, home string, now time.Time, policy *MachineGitPolicy) (*MachineKeep, error) {
	return captureMachineGovernance(ctx, root, home, now, true, policy)
}

func captureMachineGovernance(ctx context.Context, root, home string, now time.Time, normalize bool, policy *MachineGitPolicy) (out *MachineKeep, returned error) {
	if now.IsZero() {
		return nil, errors.New("machine governance requires an explicit observation clock")
	}
	store, err := openClassificationRoot(root)
	if err != nil {
		return nil, err
	}
	out = &MachineKeep{store: store, home: home, gitPolicy: policy}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	out.root, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return out, err
	}
	value, err := classifyAtStore(ctx, store, home)
	if err != nil {
		return out, err
	}
	if normalize {
		value, err = classifyMachineLayout(ctx, store, home, value)
		if err != nil {
			return out, err
		}
		if value.Status == "legacy-owned" {
			return out, out.captureOwnedLegacy(ctx, value, now)
		}
	}
	if !slices.Contains([]string{"canonical", "canonical-with-foreign", "canonical-with-preserved-legacy"}, value.Status) {
		return out, fmt.Errorf("governance classification blocks machine keep: %s", value.Status)
	}
	out.canonical, err = store.SelectMetadata(ctx, Canonical, safeio.MetadataObserve)
	if err != nil {
		return out, err
	}
	if value.Status != "canonical" {
		out.legacy, err = store.SelectMetadata(ctx, Legacy, safeio.MetadataObserve)
		if err != nil {
			return out, err
		}
	}
	out.snapshot, err = canonicalMigrationSnapshotAt(ctx, store)
	if err != nil {
		return out, err
	}
	writes, err := canonicalNormalizationWrites(out.snapshot, now)
	if err != nil {
		return out, err
	}
	if len(writes) != 0 && !normalize {
		return out, ErrMachineNormalizationRequired
	}
	rootFacts, err := out.root.Facts()
	if err != nil {
		return out, err
	}
	canonicalFacts, err := out.canonical.Facts()
	if err != nil {
		return out, err
	}
	entries, err := json.Marshal(out.snapshot.Entries)
	if err != nil {
		return out, err
	}
	out.before = MachineKeepBefore{Format: machineKeepFormat, RootSHA256: store.Fingerprint(), RootNativeID: rootFacts.NativeID,
		CanonicalNativeID: canonicalFacts.NativeID, Classification: value, InventorySHA256: digest(entries), Inputs: []MachineKeepInput{}}
	if len(writes) != 0 {
		out.writes, err = out.planNormalization(ctx, writes)
		if err != nil {
			return out, err
		}
	}
	for _, file := range out.snapshot.Files {
		name := Canonical + "/" + file.Path
		if err := out.captureOwnedInput(ctx, name, file); err != nil {
			return out, err
		}
	}
	if err := out.Check(ctx); err != nil {
		return out, err
	}
	if _, err := out.EncodeBefore(); err != nil {
		return out, err
	}
	return out, nil
}

func (p *MachineKeep) MigratesGitPolicy() bool { return p.migratesGitPolicy }

func (p *MachineKeep) machineGitPolicyPath() string {
	if p.gitPolicy == nil || p.migratesGitPolicy {
		return ""
	}
	return p.gitPolicy.Path
}

func (p *MachineKeep) checkMachineGitPolicy(ctx context.Context) error {
	if p.gitPolicy == nil {
		return nil
	}
	if p.gitPolicy.Check == nil {
		return safeio.ErrChanged
	}
	return p.gitPolicy.Check(ctx, p.migratesGitPolicy)
}

func (p *MachineKeep) captureOwnedInput(ctx context.Context, name string, file legacyFile) error {
	raw, version, err := p.store.SelectInput(ctx, name, maxInitFileBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	p.inputs = append(p.inputs, machineKeepInput{path: name, version: version})
	facts, err := version.Facts()
	if err != nil || !bytes.Equal(raw, file.Raw) || facts.Mode.Perm() != file.Mode {
		return errors.Join(safeio.ErrChanged, err)
	}
	p.before.Inputs = append(p.before.Inputs, MachineKeepInput{Path: name, SHA256: facts.SHA256, NativeID: facts.NativeID, Mode: uint32(facts.Mode.Perm())})
	return nil
}

func (p *MachineKeep) checkLocked(ctx context.Context) error {
	if p.closed || p.store == nil || p.root == nil {
		return errors.New("machine governance keep is closed or unselected")
	}
	if p.legacyPlan != nil {
		return p.checkOwnedLegacyBefore(ctx)
	}
	if err := p.root.CheckDirectory(ctx, p.store, "."); err != nil {
		return err
	}
	if err := p.canonical.CheckDirectory(ctx, p.store, Canonical); err != nil {
		return err
	}
	for _, input := range p.inputs {
		if err := input.version.Check(ctx, p.store, input.path); err != nil {
			return err
		}
	}
	if err := p.checkClassification(ctx); err != nil {
		return err
	}
	pointer, _, _, err := inspectInitTransaction(ctx, p.store)
	if err != nil {
		return err
	}
	if pointer.ID != "" && pointer.State != "applied" && pointer.State != "rolled-back" {
		return errors.New("project governance has unfinished native initialization work")
	}
	current, err := canonicalMigrationSnapshotAt(ctx, p.store)
	if err != nil {
		return err
	}
	if !slices.Equal(current.Entries, p.snapshot.Entries) || len(current.Files) != len(p.snapshot.Files) {
		return errors.New("machine governance inventory changed after selection")
	}
	for n, file := range current.Files {
		original := p.snapshot.Files[n]
		if file.Path != original.Path || file.Mode != original.Mode || !bytes.Equal(file.Raw, original.Raw) {
			return errors.New("machine governance normalization inputs changed after selection")
		}
	}
	// The reclassification/snapshot reads cannot replace the original handle
	// fences. Check them again after every new observation and before return.
	for _, input := range p.inputs {
		if err := input.version.Check(ctx, p.store, input.path); err != nil {
			return err
		}
	}
	if err := p.canonical.CheckDirectory(ctx, p.store, Canonical); err != nil {
		return err
	}
	if p.legacy != nil {
		if err := p.legacy.CheckDirectory(ctx, p.store, Legacy); err != nil {
			return err
		}
	}
	return p.root.CheckDirectory(ctx, p.store, ".")
}

func (p *MachineKeep) checkClassification(ctx context.Context) error {
	if p.legacy != nil {
		if err := p.legacy.CheckDirectory(ctx, p.store, Legacy); err != nil {
			return err
		}
	}
	value, err := classifyAtStore(ctx, p.store, p.home)
	if err != nil {
		return err
	}
	before := p.before.Classification
	if value.Status != before.Status || value.Code != before.Code || value.ProjectID != before.ProjectID || value.SourceFingerprint != before.SourceFingerprint {
		return errors.New("machine governance classification changed after selection")
	}
	if p.legacy != nil {
		return p.legacy.CheckDirectory(ctx, p.store, Legacy)
	}
	return nil
}

// CheckCanonicalIdentity joins the producer selection to the lease namespace.
func (p *MachineKeep) CheckCanonicalIdentity(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.before.CanonicalNativeID != id || id == "" && !p.IsLegacyMigration() {
		return safeio.ErrChanged
	}
	return nil
}

// DecodeMachineKeepBefore reads bounded recorded facts for machine recovery.
// Recovery never uses these observations to restore governance files.
func DecodeMachineKeepBefore(raw []byte, root, status string) (MachineKeepBefore, error) {
	var before MachineKeepBefore
	if err := strictjson.DecodeBounded(raw, &before, 16*strictjson.MaxBytes); err != nil {
		return MachineKeepBefore{}, err
	}
	value := before.Classification
	ownedLegacy := status == "legacy-owned"
	if before.Format != machineKeepFormat || before.RootSHA256 != digest([]byte(root)) ||
		before.RootNativeID == "" || !ownedLegacy && before.CanonicalNativeID == "" || !migrationDigestPattern.MatchString(before.InventorySHA256) ||
		value.Format != "tenetora-go-governance-classification-v1" || !ownedLegacy && !slices.Contains([]string{"canonical", "canonical-with-foreign", "canonical-with-preserved-legacy"}, status) ||
		value.Status != status || value.AuthorizationEligible || !ownedLegacy && value.ProjectID == "" ||
		value.SourceFingerprint != "" && !migrationDigestPattern.MatchString(value.SourceFingerprint) || before.Inputs == nil {
		return MachineKeepBefore{}, errors.New("invalid machine governance Before")
	}
	if ownedLegacy {
		if before.LegacyNativeID == "" || !migrationDigestPattern.MatchString(before.LegacyTreeSHA256) ||
			!migrationDigestPattern.MatchString(before.LegacyBackupSHA256) || before.MigratedProjectID == "" || before.NormalizationID == "" {
			return MachineKeepBefore{}, errors.New("invalid machine legacy source or destination")
		}
		if runtime.GOOS == "windows" && (!before.LegacySource.Valid() || before.LegacySource.DirectoryID != before.LegacyNativeID || before.LegacySource.RootID != before.RootNativeID) {
			return MachineKeepBefore{}, errors.New("missing or inconsistent original Windows migration profile")
		}
	} else if before.LegacyNativeID != "" || before.LegacySource != (safeio.LegacyRetirementSource{}) || before.LegacyTreeSHA256 != "" || before.LegacyBackupSHA256 != "" || before.MigratedProjectID != "" {
		return MachineKeepBefore{}, errors.New("unexpected machine legacy source or destination")
	}
	if before.NormalizationID != "" && !initIDPattern.MatchString(before.NormalizationID) ||
		before.PrivacySHA256 != "" && (before.NormalizationID == "" || !migrationDigestPattern.MatchString(before.PrivacySHA256)) ||
		before.GitPrivacySHA256 != "" && (!ownedLegacy || !migrationDigestPattern.MatchString(before.GitPrivacySHA256)) ||
		(before.PriorInitID == "") != (before.PriorInitEvent == "") ||
		before.PriorInitID != "" && !initIDPattern.MatchString(before.PriorInitID) {
		return MachineKeepBefore{}, errors.New("invalid machine governance transaction identity")
	}
	seen := map[string]bool{}
	for _, input := range before.Inputs {
		allowed := strings.HasPrefix(input.Path, Canonical+"/")
		if ownedLegacy {
			allowed = input.Path == canonicalIgnore || input.Path == ".gitignore" || legacyAdapterPath(input.Path)
		}
		if !validReference(input.Path) || !allowed || input.NativeID == "" ||
			!migrationDigestPattern.MatchString(input.SHA256) || input.Mode > 0777 || seen[input.Path] {
			return MachineKeepBefore{}, errors.New("invalid machine governance input observation")
		}
		seen[input.Path] = true
	}
	if !ownedLegacy && !seen[path.Join(Canonical, "manifest.json")] {
		return MachineKeepBefore{}, errors.New("machine governance Before has no manifest")
	}
	if len(before.PrivateAdapters) > 512 || !ownedLegacy && len(before.PrivateAdapters) != 0 {
		return MachineKeepBefore{}, errors.New("invalid machine legacy private adapter selection")
	}
	for _, adapter := range before.PrivateAdapters {
		if !seen[adapter] || adapter == legacyGitExclude || !legacyAdapterPath(adapter) && adapter != ".gitignore" {
			return MachineKeepBefore{}, errors.New("private adapter is not an original selected input")
		}
	}
	return before, nil
}

func (p *MachineKeep) Check(ctx context.Context) error {
	if p == nil {
		return errors.New("machine governance keep is missing")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checkLocked(ctx)
}

func (p *MachineKeep) EncodeBefore() ([]byte, error) {
	if p == nil {
		return nil, errors.New("machine governance keep is missing")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.before.Format != machineKeepFormat {
		return nil, errors.New("machine governance keep is closed or unselected")
	}
	raw, err := json.Marshal(p.before)
	if err != nil || len(raw) > 16*strictjson.MaxBytes {
		return nil, errors.Join(errors.New("machine governance Before exceeds the bounded protocol"), err)
	}
	return raw, nil
}

func (p *MachineKeep) Classification() Classification {
	if p == nil {
		return Classification{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return Classification{}
	}
	value := p.before.Classification
	value.Families = slices.Clone(value.Families)
	value.Signals = slices.Clone(value.Signals)
	value.Foreign = slices.Clone(value.Foreign)
	value.Unknown = slices.Clone(value.Unknown)
	return value
}

func (p *MachineKeep) Close() (returned error) {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.releaseInit != nil {
		returned = errors.Join(returned, p.releaseInit())
	}
	if p.releaseMigration != nil {
		returned = errors.Join(returned, p.releaseMigration())
	}
	returned = errors.Join(returned, p.controlInput.Close(), p.preparedPrivacy.Close(), p.gitPrivacyInput.Close())
	if p.legacyPlan != nil && p.legacyPlan.backup != nil {
		returned = errors.Join(returned, p.legacyPlan.backup.Close())
	}
	for n := len(p.inputs) - 1; n >= 0; n-- {
		returned = errors.Join(returned, p.inputs[n].version.Close())
	}
	returned = errors.Join(returned, p.legacy.Close(), p.canonical.Close(), p.root.Close())
	if p.store != nil {
		returned = errors.Join(returned, p.store.Close())
	}
	return returned
}

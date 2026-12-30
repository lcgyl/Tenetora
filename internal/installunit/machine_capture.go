package installunit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"sync"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// MachineBefore contains PRIVATE actual Before bytes for the machine journal.
// Never place it in public feedback. BeforeFacts supplies bounded diagnostics.
// Serialized values never authorize apply, restoration, or skipping locks.
type MachineBefore struct {
	Namespace            installcoord.TargetFacts   `json:"namespace"`
	AuxiliaryNamespaces  []installcoord.TargetFacts `json:"auxiliary_namespaces,omitempty"`
	Source               sourceIdentity             `json:"actual_before_source"`
	DesiredSource        sourceIdentity             `json:"desired_source"`
	SourceSnapshotSHA256 string                     `json:"source_snapshot_sha256"`
	UnitDirectory        string                     `json:"unit_directory,omitempty"`
	CurrentPath          string                     `json:"current_path,omitempty"`
	OperationPath        string                     `json:"operation_path,omitempty"`
	OperationRaw         []byte                     `json:"operation_raw,omitempty"`
	IntentRaw            []byte                     `json:"intent_raw,omitempty"`
	TerminalRaw          []byte                     `json:"terminal_raw,omitempty"`
	Format               string                     `json:"format"`
	Tool                 string                     `json:"tool"`
	Scope                string                     `json:"scope"`
	TargetRoot           string                     `json:"target_root"`
	Present              bool                       `json:"target_present"`
	UnitID               string                     `json:"unit_id,omitempty"`
	CurrentReceipt       []byte                     `json:"current_receipt,omitempty"`
	Resources            []MachineResourceBefore    `json:"resources"`
	PrivatePreparation   string                     `json:"private_preparation"`
	CursorBefore         *machineAuthoredBefore     `json:"cursor_before,omitempty"`
	DSHPatchBefore       *machineAuthoredBefore     `json:"dsh_patch_before,omitempty"`
	DSHManifest          *machineAuthoredBefore     `json:"dsh_manifest,omitempty"`
	ClaudeNative         bool                       `json:"claude_native,omitempty"`
	ClaudeDocuments      []machineAuthoredBefore    `json:"claude_documents,omitempty"`
	CodexNative          bool                       `json:"codex_native,omitempty"`
	CodexConfig          *machineAuthoredBefore     `json:"codex_config,omitempty"`
	ZCodeDocuments       []machineAuthoredBefore    `json:"zcode_documents,omitempty"`
	ZCodeMissingCache    bool                       `json:"zcode_missing_cache,omitempty"`
	ZCodeNewProfile      bool                       `json:"zcode_new_profile,omitempty"`
	CodexAdoption        *codexAdoptionSpec         `json:"codex_adoption,omitempty"`
	CodexProjectHook     *machineAuthoredBefore     `json:"codex_project_hook,omitempty"`
	CodexProjectConfigs  []machineCodexConfigBefore `json:"codex_project_configs,omitempty"`
}

type machineAuthoredBefore struct {
	Path     string `json:"path"`
	NativeID string `json:"native_id"`
	SHA256   string `json:"sha256"`
	Mode     uint32 `json:"mode"`
}

func (b *machineAuthoredBefore) matches(proof *safeio.PublicationProof) bool {
	if b == nil || proof == nil {
		return b == nil && proof == nil
	}
	return b.Path == proof.Path && b.NativeID == proof.FileID && b.SHA256 == proof.SHA && b.Mode == proof.Mode
}

func machineAuthoredFacts(name string, input *safeio.InputVersion) (*machineAuthoredBefore, error) {
	if input == nil {
		return nil, nil
	}
	facts, err := input.Facts()
	if err != nil {
		return nil, err
	}
	return &machineAuthoredBefore{Path: name, NativeID: facts.NativeID, SHA256: facts.SHA256, Mode: uint32(facts.Mode.Perm())}, nil
}

func (b *machineAuthoredBefore) check(ctx context.Context, s *safeio.Store, name string, limit int64) error {
	_, selected, err := s.SelectInput(ctx, name, limit, safeio.InputAuthored)
	if recoveryInputMissing(err) && b == nil {
		return nil
	}
	if err != nil {
		return err
	}
	actual, err := machineAuthoredFacts(name, selected)
	err = errors.Join(err, selected.Check(ctx, s, name), selected.Close())
	if err != nil || b == nil || actual == nil || *actual != *b {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}

type MachineResourceBefore struct {
	Proof   *safeio.PublicationProof `json:"proof,omitempty"`
	Path    string                   `json:"path"`
	Present bool                     `json:"present"`
	SHA256  string                   `json:"sha256,omitempty"`
	Mode    uint32                   `json:"mode,omitempty"`
	Content []byte                   `json:"content,omitempty"`
}

// MachineOutcome keeps a prior observed decision separate from barriers
// actually completed by this participant invocation.
type MachineOutcome struct {
	CompensationCommitted     bool                           `json:"compensation_committed"`
	CompensationDurable       bool                           `json:"compensation_durable"`
	TargetPreparation         *installcoord.PreparationFacts `json:"target_preparation,omitempty"`
	UnitPreparation           string                         `json:"unit_preparation,omitempty"`
	Result                    Result                         `json:"unit"`
	Changed                   bool                           `json:"changed"`
	FreshDurabilityConfirmed  bool                           `json:"fresh_durability_confirmed"`
	PriorCommitObserved       bool                           `json:"prior_commit_observed"`
	Compensated               bool                           `json:"compensated"`
	CompensationTransactionID string                         `json:"compensation_transaction_id,omitempty"`
}

type machineInput struct {
	proof   safeio.PublicationProof
	raw     []byte
	version *safeio.InputVersion
}

// MachineParticipant retains its original selection and the unit producer's
// locks. Its fields are deliberately opaque and cannot be reconstructed from
// MachineBefore or a caller-provided ownership token.
type MachineParticipant struct {
	mu                  sync.Mutex
	options             Options
	namespace           *installcoord.Target
	preparation         *installcoord.PreparedTarget
	afterWire           *wire
	after               receipt
	compensation        *operation
	compensationReceipt bool
	source              installownership.Report
	before              MachineBefore
	auxiliary           []*installcoord.Target
	observed            *selected
	inputs              []machineInput
	authoredInput       *safeio.InputVersion
	current             receipt
	currentWire         *wire
	active              *selected
	outcome             MachineOutcome
	applied             bool
	closed              bool
}

func (p *MachineParticipant) Before() MachineBefore {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.before
	b.CurrentReceipt = slices.Clone(b.CurrentReceipt)
	b.Namespace.Missing = slices.Clone(b.Namespace.Missing)
	b.AuxiliaryNamespaces = slices.Clone(b.AuxiliaryNamespaces)
	b.OperationRaw = slices.Clone(b.OperationRaw)
	b.IntentRaw = slices.Clone(b.IntentRaw)
	b.TerminalRaw = slices.Clone(b.TerminalRaw)
	b.Resources = slices.Clone(b.Resources)
	b.ClaudeDocuments = slices.Clone(b.ClaudeDocuments)
	b.ZCodeDocuments = slices.Clone(b.ZCodeDocuments)
	b.CodexProjectConfigs = slices.Clone(b.CodexProjectConfigs)
	if b.CodexAdoption != nil {
		copy := *b.CodexAdoption
		copy.Receipt = slices.Clone(copy.Receipt)
		b.CodexAdoption = &copy
	}
	for n := range b.CodexProjectConfigs {
		if file := b.CodexProjectConfigs[n].File; file != nil {
			copy := *file
			b.CodexProjectConfigs[n].File = &copy
		}
	}
	if b.CodexProjectHook != nil {
		hook := *b.CodexProjectHook
		b.CodexProjectHook = &hook
	}
	if b.CodexConfig != nil {
		config := *b.CodexConfig
		b.CodexConfig = &config
	}
	if b.CursorBefore != nil {
		cursor := *b.CursorBefore
		b.CursorBefore = &cursor
	}
	if b.DSHPatchBefore != nil {
		patch := *b.DSHPatchBefore
		b.DSHPatchBefore = &patch
	}
	if b.DSHManifest != nil {
		manifest := *b.DSHManifest
		b.DSHManifest = &manifest
	}
	for n := range b.Resources {
		b.Resources[n].Content = slices.Clone(b.Resources[n].Content)
		if b.Resources[n].Proof != nil {
			proof := *b.Resources[n].Proof
			b.Resources[n].Proof = &proof
		}
	}
	return b
}

func machineLifecycleScope(o Options) bool {
	return dshUnitScope(o.Tool, o.Scope) || zcodeGlobal(o.Tool, o.Scope) || machineMarketplaceScope(o) ||
		machineCodexProjectRoute(o) || supportedLifecycleScope(o.Tool, o.Scope) &&
		(o.Tool != "codex" || o.CodexHooks != "project")
}

func machineRuntimeScope(o Options) bool {
	return runtimeAdapter(o.Tool) && (o.Scope == "project" || o.Scope == "global")
}

func machineMarketplaceScope(o Options) bool {
	return claudeGlobal(o.Tool, o.Scope) || codexGlobal(o.Tool, o.Scope) && o.CodexHooks != "project"
}

func machineAbsentResources(ctx context.Context, o Options, source sourceIdentity) ([]resource, error) {
	base := filepath.Base(o.TargetRoot)
	if machineRuntimeScope(o) {
		view := &selected{options: o, executionIdentity: source}
		return view.baseResourcesFromSource(ctx, base, source.Version, source.ManifestSHA256, source.SourceSHA256)
	}
	if machineMarketplaceScope(o) {
		base += "/skills"
	}
	return lifecycleResources(base, source.Version)
}

func machineOptions(ctx context.Context, o Options, restarting bool) (Options, error) {
	if o.Action == "" {
		o.Action = "install"
	}
	acceptedMode := o.Mode == "copy" || o.Mode == "auto" || o.Mode == "symlink"
	if !machineLifecycleScope(o) && !machineRuntimeScope(o) || !acceptedMode {
		return o, ErrUnsupported
	}
	if err := validateRuntimeRequest(o); err != nil {
		return o, err
	}
	if o.Action != "install" && o.Action != "update" || o.Now.IsZero() {
		return o, ErrUnsupported
	}
	if o.MachineUpgrade != nil && o.Action != "update" {
		return o, ErrUnsupported
	}
	homes, err := installregistry.ResolveHomes(installregistry.Config{UserHome: o.Homes.UserHome, OSUserHome: o.Homes.OSUserHome, RuntimeHome: o.Homes.RuntimeHome, RegistryHome: o.Homes.RegistryHome})
	if err != nil {
		return o, err
	}
	o.Homes = homes
	o.Root, err = installregistry.NormalizePath(o.Root, homes.UserHome)
	if err != nil {
		return o, err
	}
	if o.Scope == "project" && installregistry.IsReservedProjectRoot(o.Root, homes) {
		return o, ErrConflict
	}
	if o.Tool == "codex" && o.CodexHooks == "off" && !o.CodexProjectCompanion {
		_, found, targetErr := CodexProjectRemovalTarget(ctx, o)
		if targetErr != nil {
			return o, targetErr
		}
		if found {
			o.codexProjectMode = "off"
		}
	}
	if err := routeCodexCanonicalNative(ctx, &o); err != nil {
		return o, err
	}
	if machineCodexProjectRoute(o) {
		selection := o
		legacyTarget := filepath.Join(o.Root, ".codex", "skills")
		if restarting && o.TargetRoot == legacyTarget {
			// The restart selector checks this geometry against the retained
			// Before and authenticates the producer, including a pending controller.
			selection.codexProjectLayout = &codexProjectLayout{Target: legacyTarget}
		} else {
			layout, layoutErr := selectCodexProjectLayout(ctx, o)
			if layoutErr != nil {
				return o, layoutErr
			}
			selection.codexProjectLayout = layout
			if layout != nil {
				defer layout.Legacy.close()
			}
		}
		o.TargetRoot, err = selectedTarget(selection)
	} else {
		o.TargetRoot, err = selectedTarget(o)
	}
	if err != nil {
		return o, err
	}
	if o.TargetRoot == homes.RuntimeHome || inside(homes.RuntimeHome, o.TargetRoot) || o.TargetRoot == filepath.Dir(o.TargetRoot) {
		return o, ErrConflict
	}
	return o, nil
}

func (p *MachineParticipant) capturePresent(ctx context.Context) error {
	s, err := selectUnitPhase(machineSelectionContext(ctx, nil), p.options, true)
	if err != nil {
		return err
	}
	p.observed = s
	p.before.UnitID = s.binding.UnitID
	p.before.UnitDirectory = s.unitDir
	p.before.CurrentPath = s.currentPath
	p.before.OperationPath = s.operationPath
	if s.codexAdoption != nil {
		a := s.codexAdoption
		if a.pending != nil || a.receipt.CodexProject != nil || len(a.receipt.Links) == 0 && !allLifecycleCopies(s.lifecycle) ||
			len(a.receipt.Links) != 0 && !sameCodexAdoptionSkillModes(a.receipt.Lifecycle, s.lifecycle) && !s.machineAdoptsLinkedSkillsAsCopies(a) {
			return ErrUnsupported
		}
		p.before.CodexAdoption = &codexAdoptionSpec{Binding: a.old.binding, Store: a.old.target.Path(), Receipt: slices.Clone(a.raw),
			IntentSHA: digest(a.intentWire.raw), TerminalSHA: digest(a.terminalWire.raw)}
	}
	if err := p.captureMachineClaude(ctx); err != nil {
		return fmt.Errorf("capture Claude configuration: %w", err)
	}
	if err := p.captureMachineCodex(ctx); err != nil {
		return fmt.Errorf("capture Codex configuration: %w", err)
	}
	if err := p.captureMachineCodexProject(ctx); err != nil {
		return fmt.Errorf("capture Codex project Hook: %w", err)
	}
	if s.zcode != nil {
		p.before.ZCodeDocuments, err = s.captureMachineAuthoredDocuments(ctx, s.zcodeDocumentNames())
		if err != nil {
			return fmt.Errorf("capture ZCode configuration: %w", err)
		}
	}
	name := ""
	before := &p.before.CursorBefore
	if s.options.Tool == "cursor" && (!s.runtimeShadow() || s.options.MachineRoleDemotion) {
		name = s.primaryRuntimePath()
	} else if s.dsh != nil && s.dsh.mode == "native" {
		p.before.DSHManifest, err = machineAuthoredFacts(s.dsh.manifest, s.dsh.manifestVersion)
		if err != nil || p.before.DSHManifest == nil {
			return errors.Join(ErrConflict, err)
		}
		name, before = s.dsh.patch, &p.before.DSHPatchBefore
	}
	if name != "" {
		_, input, err := s.target.SelectInput(ctx, name, s.resourceLimit(name), safeio.InputAuthored)
		if err != nil && !recoveryInputMissing(err) {
			return err
		}
		p.authoredInput = input
		*before, err = machineAuthoredFacts(name, input)
		if err != nil {
			return err
		}
	}
	controller, err := s.home.EntryKind(s.operationPath)
	if errors.Is(err, fs.ErrNotExist) {
		_ = controller
		if err := s.checkInitialMachineBeforeResources(ctx, p.before); err != nil {
			return fmt.Errorf("initial unit resources: %w", err)
		}
		logical, err := s.machineDesiredResources(ctx, p.before.DesiredSource)
		if err != nil {
			return err
		}
		if !s.machineUsesSelectedResources() {
			logical, err = machineAbsentResources(ctx, p.options, p.before.DesiredSource)
			if err != nil {
				return err
			}
		}
		for _, r := range logical {
			p.before.Resources = append(p.before.Resources, MachineResourceBefore{Path: r.Path})
		}
		return nil
	}
	if err != nil {
		return err
	}
	op, err := s.readOperationReadonly(ctx)
	if err != nil {
		return err
	}
	if op == nil {
		return ErrConflict
	}
	defer op.wire.close()
	view, err := s.selectRecovery(ctx, op)
	if err != nil {
		return err
	}
	defer view.close()
	if !view.terminalPresent || view.pending || view.terminal.Status != "committed" {
		return ErrRecovery
	}
	current, raw := view.current, slices.Clone(view.currentRaw)
	if machineRuntimeScope(p.options) && !emptyRestoredLifecycle(current) && !s.sameRuntimeRole(current.Runtime) &&
		!s.canPromoteMachineShadow(current) && !s.canDemoteMachineRuntime(current) {
		return ErrUnsupported
	}
	if len(current.Links) != 0 {
		if err := s.checkLinkedMachineTopology(ctx, current); err != nil && !s.machineLinkToCopy(current) &&
			!((s.machineClaudeNative() || s.machineCodexNative()) && s.machineConvertsMarketplaceFallback(current)) {
			return err
		}
	} else if !allLifecycleCopies(current.Lifecycle) {
		return ErrUnsupported
	}
	if !allLifecycleCopies(s.lifecycle) && len(current.Links) == 0 && !emptyRestoredLifecycle(current) &&
		!s.machineCopyToLink(current) {
		return ErrUnsupported
	}
	p.current = current
	p.before.ZCodeMissingCache = s.zcodeCacheMissing(ctx, current)
	if s.machineClaudeNative() && current.Claude == nil && len(current.Resources) != 0 && !s.machineConvertsMarketplaceFallback(current) {
		return ErrUnsupported
	}
	if s.machineCodexNative() && (current.CodexProject != nil && !s.codexCanonicalNative() || len(current.CodexProjects) != 0 ||
		current.Codex == nil && len(current.Resources) != 0 && !s.machineConvertsMarketplaceFallback(current)) {
		return ErrUnsupported
	}
	if s.machineCodexProject() && !emptyRestoredLifecycle(current) {
		legacy := current.CodexProject == nil && s.codexProject.spec.LegacySkillBase != ""
		if !legacy && (current.CodexProject == nil || !machineCodexProjectMode(current.CodexProject.Mode)) ||
			current.Codex != nil && !s.codexCanonicalNative() || len(current.CodexProjects) != 0 {
			return ErrUnsupported
		}
	}
	p.before.Source = current.Source
	p.before.OperationRaw = slices.Clone(op.wire.raw)
	p.before.IntentRaw = slices.Clone(view.intentWire.raw)
	p.before.TerminalRaw = slices.Clone(view.terminalWire.raw)
	p.before.CurrentReceipt = raw
	p.currentWire = view.currentWire
	view.currentWire = nil
	for _, proof := range current.Resources {
		if s.machineAuthoredDocument(proof.Path) {
			continue
		}
		if p.before.ZCodeMissingCache {
			p.before.Resources = append(p.before.Resources, MachineResourceBefore{Path: proof.Path})
			continue
		}
		raw, version, err := s.target.SelectPublicationInput(ctx, proof, proof.Path, s.resourceLimit(proof.Path))
		if err != nil {
			return err
		}
		p.inputs = append(p.inputs, machineInput{proof: proof, raw: raw, version: version})
		p.before.Resources = append(p.before.Resources, MachineResourceBefore{Path: proof.Path, Present: true, SHA256: proof.SHA, Mode: proof.Mode, Content: slices.Clone(raw), Proof: &proof})
	}
	captured := map[string]bool{}
	for _, r := range p.before.Resources {
		captured[r.Path] = true
	}
	resources, err := s.machineDesiredResources(ctx, p.before.DesiredSource)
	if err != nil {
		return err
	}
	if current.MachineRestore != nil && len(current.Resources) == 0 && !allLifecycleCopies(s.lifecycle) {
		resources, err = machineAbsentResources(ctx, p.options, p.before.DesiredSource)
		if err != nil {
			return err
		}
	}
	for _, r := range resources {
		if !captured[r.Path] {
			p.before.Resources = append(p.before.Resources, MachineResourceBefore{Path: r.Path})
		}
	}
	if s.options.Tool == "cursor" && s.options.MachineRoleDemotion {
		p.before.Resources = append(p.before.Resources, MachineResourceBefore{Path: s.primaryRuntimePath()})
	}
	if current.MachineRestore != nil && len(current.Resources) == 0 {
		p.before.Source = sourceIdentity{}
	}
	return p.checkOriginal(ctx)
}

func (p *MachineParticipant) checkOriginal(ctx context.Context) error {
	if p.closed {
		return fs.ErrClosed
	}
	if p.observed == nil {
		return nil
	}
	s := p.observed
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	if err := s.checkMachineClaude(ctx, p.before); err != nil {
		return err
	}
	if err := s.checkMachineCodex(ctx, p.before); err != nil {
		return err
	}
	if err := s.checkMachineCodexProject(ctx, p.before, true); err != nil {
		return err
	}
	if err := s.checkMachineZcode(ctx, p.before); err != nil {
		return err
	}
	if p.currentWire != nil && p.currentWire.version != nil {
		if err := p.currentWire.version.Check(ctx, s.home, s.currentPath); err != nil {
			return err
		}
	} else if _, err := s.home.EntryKind(s.currentPath); !errors.Is(err, fs.ErrNotExist) {
		return ErrConflict
	}
	for _, input := range p.inputs {
		if err := input.version.Check(ctx, s.target, input.proof.Path); err != nil {
			return err
		}
		if err := s.target.CheckPublication(ctx, input.proof); err != nil {
			return err
		}
	}
	name := ""
	if s.options.Tool == "cursor" && (!s.runtimeShadow() || s.options.MachineRoleDemotion) {
		name = s.primaryRuntimePath()
	} else if s.dsh != nil && s.dsh.mode == "native" {
		name = s.dsh.patch
		if err := s.validateDSHPolicy(ctx); err != nil {
			return err
		}
	}
	if name != "" {
		if p.authoredInput != nil {
			if err := p.authoredInput.Check(ctx, s.target, name); err != nil {
				return err
			}
		} else if _, err := s.target.EntryKind(name); !recoveryInputMissing(err) {
			return errors.Join(ErrConflict, err)
		}
	}
	for _, proof := range p.current.Links {
		if err := s.target.CheckSymlink(ctx, proof); err != nil {
			return err
		}
	}
	if len(p.inputs) == 0 {
		return s.checkInitialMachineBeforeResources(ctx, p.before)
	}
	return nil
}

func (s *selected) checkInitialMachineBeforeResources(ctx context.Context, before MachineBefore) error {
	if before.CodexAdoption == nil {
		return s.checkInitialMachineResources(ctx)
	}
	a := s.codexAdoption
	if a == nil || !machineCodexAdoptionMatches(a.old.binding, a.old.target.Path(), a.raw,
		digest(a.intentWire.raw), digest(a.terminalWire.raw), before.CodexAdoption) {
		return ErrConflict
	}
	if err := s.checkCodexProfileAdoption(ctx); err != nil {
		return err
	}
	for _, resource := range s.resources {
		if s.machineAuthoredDocument(resource.Path) || s.machineCodexAdoptedPath(resource.Path, before.CodexAdoption) ||
			s.machineAdoptionCopyChild(resource.Path) {
			continue
		}
		if _, err := s.target.EntryKind(resource.Path); !recoveryInputMissing(err) {
			return errors.Join(ErrConflict, err)
		}
	}
	return a.old.verifyReceipt(ctx, a.receipt)
}

func (s *selected) checkLinkedMachineTopology(ctx context.Context, r receipt) error {
	if r.Lifecycle == nil || s.lifecycle == nil || len(r.Lifecycle.Skills) != len(s.lifecycle.Skills) {
		return ErrUnsupported
	}
	for n, item := range r.Lifecycle.Skills {
		if item.Path != s.lifecycle.Skills[n].Path || item.Kind != s.lifecycle.Skills[n].Kind {
			return ErrUnsupported
		}
	}
	if r.Source != s.executionIdentity {
		return nil
	}
	if len(r.Resources) != len(s.resources) {
		return ErrUnsupported
	}
	if err := s.observeLifecycleGeneration(r); err != nil {
		return err
	}
	if !sameLifecycleModes(r.Lifecycle, s.lifecycle) {
		return ErrUnsupported
	}
	proofs := make(map[string]safeio.PublicationProof, len(r.Resources))
	for _, proof := range r.Resources {
		proofs[proof.Path] = proof
	}
	for _, resource := range s.resources {
		if s.machineAuthoredDocument(resource.Path) {
			continue
		}
		proof := proofs[resource.Path]
		if proof.SHA != resource.SHA256 || proof.Mode != resource.Mode {
			return ErrUnsupported
		}
	}
	for _, proof := range r.Links {
		if err := s.target.CheckSymlink(ctx, proof); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) checkInitialMachineResources(ctx context.Context) error {
	if s.lifecycle != nil {
		for _, item := range s.lifecycle.Skills {
			if item.Kind == "symlink" {
				if _, err := s.target.EntryMode(ctx, item.Path); !errors.Is(err, fs.ErrNotExist) ||
					errors.Is(err, safeio.ErrChanged) || errors.Is(err, safeio.ErrFixedPending) {
					return errors.Join(ErrConflict, err)
				}
			}
		}
	}
	for _, resource := range s.resources {
		if s.machineAuthoredDocument(resource.Path) {
			continue
		}
		if _, err := s.target.EntryKind(resource.Path); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrConflict, err)
		}
	}
	return nil
}

func (s *selected) closeMachineSelection() (returned error) {
	if s == nil {
		return nil
	}
	// Release retained SDK inputs before the filesystem roots and locks.
	s.claude.close()
	s.codex.close()
	s.codexProject.close()
	s.dsh.close()
	s.zcode.close()
	if s.cursor != nil {
		s.cursor.close()
	}
	for _, unlock := range []func() error{s.unlockHome, s.unlockTarget, s.unlockRuntime} {
		if unlock != nil {
			returned = errors.Join(returned, unlock())
		}
	}
	s.unlockHome, s.unlockTarget, s.unlockRuntime = nil, nil, nil
	returned = errors.Join(returned, s.source.Close())
	for _, v := range []*safeio.MetadataVersion{s.homeRoot, s.targetRoot} {
		if v != nil {
			returned = errors.Join(returned, v.Close())
		}
	}
	s.homeRoot, s.targetRoot = nil, nil
	for _, store := range []*safeio.Store{s.home, s.target} {
		if store != nil {
			returned = errors.Join(returned, store.Close())
		}
	}
	s.home, s.target = nil, nil
	return returned
}

func (p *MachineParticipant) closeLocked() (returned error) {
	if p.closed {
		return nil
	}
	p.closed = true
	if p.options.machineMembership != nil {
		returned = errors.Join(returned, p.options.machineMembership.close())
	}
	for _, input := range p.inputs {
		returned = errors.Join(returned, input.version.Close())
	}
	p.inputs = nil
	returned = errors.Join(returned, p.authoredInput.Close())
	if p.compensation != nil {
		returned = errors.Join(returned, closeTransferWire(p.compensation.wire))
	}
	returned = errors.Join(returned, closeTransferWire(p.currentWire), p.active.closeMachineSelection(), p.observed.closeMachineSelection(), p.source.Close(), closeTransferWire(p.afterWire), p.preparation.Close(), p.namespace.Close())
	for _, prepared := range p.options.machineAuxPrepared {
		returned = errors.Join(returned, prepared.Close())
	}
	returned = errors.Join(returned, closeMachineAuxiliary(p.auxiliary))
	return returned
}

func (p *MachineParticipant) Close() error { p.mu.Lock(); defer p.mu.Unlock(); return p.closeLocked() }

// RetainedSource revalidation is kept inside the producer; a caller-supplied
// source identity or a serialized Before can never replace the live snapshot.
func machineCheckSource(ctx context.Context, source installownership.Report, home string) error {
	checked, err := installownership.Revalidate(ctx, installownership.Options{Home: home}, source.Snapshot)
	if err != nil {
		return err
	}
	return checked.Close()
}

func machineCheckSourceWithOptions(ctx context.Context, source installownership.Report, options Options) error {
	if options.MachineSourceCheck != nil {
		return options.MachineSourceCheck(ctx)
	}
	return machineCheckSource(ctx, source, options.Homes.RuntimeHome)
}

// CaptureMachine observes the real existing surface without preparing target
// containers or private unit state. The machine owner must persist every unit
// Before before invoking any participant Apply.
func CaptureMachine(ctx context.Context, options Options) (p *MachineParticipant, returned error) {
	o, err := machineOptions(ctx, options, false)
	if err != nil {
		return nil, err
	}
	p = &MachineParticipant{options: o, before: MachineBefore{Format: "tenetora-go-machine-unit-before-v1", Tool: o.Tool, Scope: o.Scope, TargetRoot: o.TargetRoot, Resources: []MachineResourceBefore{}, PrivatePreparation: "none"}}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, p.Close())
			p = nil
		}
	}()
	p.namespace, err = installcoord.Capture(ctx, o.TargetRoot)
	if err != nil {
		return p, err
	}
	facts, err := p.namespace.Facts()
	if err != nil {
		return p, err
	}
	if facts.Path != o.TargetRoot {
		return p, ErrConflict
	}
	p.before.Present = facts.Present
	p.before.Namespace = facts
	p.auxiliary, p.before.AuxiliaryNamespaces, err = captureMachineAuxiliary(ctx, o)
	if err != nil {
		return p, err
	}
	p.options.machineAuxiliary = p.auxiliary
	p.source, err = installownership.Inspect(ctx, installownership.Options{Home: o.Homes.RuntimeHome})
	if err != nil {
		return p, err
	}
	if err := verifyMachineExecutor(ctx, p.source, o.MachineUpgrade); err != nil {
		return p, err
	}
	p.before.SourceSnapshotSHA256 = p.source.SnapshotSHA256
	p.before.DesiredSource = machineDesiredIdentity(p.source, o.MachineUpgrade)
	if facts.Present {
		if err := p.capturePresent(ctx); err != nil {
			return p, fmt.Errorf("capture present %s %s unit: %w", o.Scope, o.Tool, err)
		}
	} else {
		if machineZcodeProfileRoute(o) {
			p.before.ZCodeDocuments, err = observeMissingMachineZcodeProfile(ctx, o)
			if err != nil {
				return p, err
			}
			p.before.ZCodeNewProfile = true
			if o.Action == "update" {
				eligible, err := AssessZCodeRetargetSource(ctx, o)
				if err != nil || !eligible {
					return p, errors.Join(ErrConflict, err)
				}
			}
		} else if o.Action == "update" {
			return p, ErrConflict
		}
		if machineCodexProjectRoute(o) {
			p.before.CodexProjectConfigs, err = observeMissingMachineCodexProject(ctx, o)
			if err != nil {
				return p, err
			}
			return p, p.checkCaptured(ctx)
		}
		if claudeGlobal(o.Tool, o.Scope) {
			policy, err := selectClaudePolicy(ctx, o)
			if err != nil {
				return p, err
			}
			defer policy.close()
			if policy.mode == "native" {
				// Native source paths include the future target directory's
				// identity. Before records namespace absence until creation.
				p.before.ClaudeNative = true
				return p, p.checkCaptured(ctx)
			}
		}
		if codexGlobal(o.Tool, o.Scope) {
			policy, err := selectCodexPolicy(ctx, o)
			if err != nil {
				return p, err
			}
			defer policy.close()
			if policy.mode == "native" {
				p.before.CodexNative = true
				return p, p.checkCaptured(ctx)
			}
		}
		if zcodeGlobal(o.Tool, o.Scope) {
			return p, p.checkCaptured(ctx)
		}
		// Paths here describe absent inputs only; no old source is rendered.
		resources, err := machineAbsentResources(ctx, o, p.before.DesiredSource)
		if err != nil {
			return p, err
		}
		for _, r := range resources {
			p.before.Resources = append(p.before.Resources, MachineResourceBefore{Path: r.Path})
		}
	}
	return p, p.checkCaptured(ctx)
}

func (p *MachineParticipant) checkCaptured(ctx context.Context) error {
	if p.closed {
		return fs.ErrClosed
	}
	if p.options.machineMembership != nil {
		if err := p.options.machineMembership.check(ctx); err != nil {
			return err
		}
	}
	if err := p.namespace.Check(ctx); err != nil {
		return err
	}
	if err := checkMachineAuxiliary(ctx, p.auxiliary, p.options.machineAuxPrepared, nil); err != nil {
		return err
	}
	if err := machineCheckSourceWithOptions(ctx, p.source, p.options); err != nil {
		return err
	}
	if target := p.options.MachineUpgrade; target != nil {
		if err := target.Check(ctx); err != nil {
			return err
		}
	}
	if !p.before.Present && machineCodexProjectRoute(p.options) {
		actual, err := observeMissingMachineCodexProject(ctx, p.options)
		if err != nil || !reflect.DeepEqual(actual, p.before.CodexProjectConfigs) {
			return errors.Join(ErrConflict, err)
		}
	}
	if p.before.ZCodeNewProfile {
		actual, err := observeMissingMachineZcodeProfile(ctx, p.options)
		if err != nil || !reflect.DeepEqual(actual, p.before.ZCodeDocuments) {
			return errors.Join(ErrConflict, err)
		}
	}
	return p.checkOriginal(ctx)
}

func (p *MachineParticipant) Check(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.applied {
		return p.checkAfter(ctx)
	}
	return p.checkCaptured(ctx)
}

// Target returns the very capture owned by this participant. Recapturing the
// same pathname cannot confer membership in a machine lease.
func (p *MachineParticipant) Target() *installcoord.Target { return p.namespace }

func (p *MachineParticipant) Targets() []*installcoord.Target {
	return append([]*installcoord.Target{p.namespace}, p.auxiliary...)
}

type machineSelectionKey struct{ prepared *installcoord.PreparedTarget }

// EncodeBefore returns private journal content only. It supplies no recovery
// factory and cannot recreate retained native ownership after process restart.
func (p *MachineParticipant) EncodeBefore() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, fs.ErrClosed
	}
	raw, err := json.Marshal(p.before)
	if err != nil {
		return nil, err
	}
	if len(raw) > 16*maxMetadataBytes {
		return nil, ErrConflict
	}
	return append(raw, '\n'), nil
}

type MachineBeforeFacts struct {
	Format               string `json:"format"`
	Tool                 string `json:"tool"`
	Scope                string `json:"scope"`
	TargetRoot           string `json:"target_root"`
	Present              bool   `json:"target_present"`
	UnitID               string `json:"unit_id,omitempty"`
	ResourceCount        int    `json:"resource_count"`
	BeforeSHA256         string `json:"before_sha256"`
	CurrentReceiptSHA256 string `json:"current_receipt_sha256,omitempty"`
}

func (p *MachineParticipant) BeforeFacts() MachineBeforeFacts {
	p.mu.Lock()
	defer p.mu.Unlock()
	return MachineBeforeFacts{Format: p.before.Format, Tool: p.before.Tool, Scope: p.before.Scope, TargetRoot: p.before.TargetRoot, Present: p.before.Present, UnitID: p.before.UnitID, ResourceCount: len(p.before.Resources), BeforeSHA256: digest(encode(p.before)), CurrentReceiptSHA256: optionalDigest(p.before.CurrentReceipt)}
}

func machinePreparationCheck(ctx context.Context) error {
	selection, ok := ctx.Value(machineSelectionKey{}).(machineSelectionKey)
	if !ok || selection.prepared == nil {
		return nil
	}
	return selection.prepared.Check(ctx)
}
func machinePreparationBind(ctx context.Context, s *selected, targetName string) error {
	selection, ok := ctx.Value(machineSelectionKey{}).(machineSelectionKey)
	if !ok || selection.prepared == nil {
		return nil
	}
	return selection.prepared.CheckSelectedMetadata(ctx, s.target, targetName, s.targetRoot)
}

// machineSelectionContext carries only an in-process opaque namespace. It is
// shared by machine application/restart; JSON and environment cannot supply it.
func machineSelectionContext(ctx context.Context, prepared *installcoord.PreparedTarget) context.Context {
	return context.WithValue(ctx, machineSelectionKey{}, machineSelectionKey{prepared: prepared})
}

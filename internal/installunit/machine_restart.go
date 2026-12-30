package installunit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// MachineRestartFacts reports managed-file restoration, never restoration of
// original directory absence or ownership of an observed container.
type MachineRestartFacts struct {
	Before              MachineBeforeFacts `json:"before"`
	State               string             `json:"state"`
	BeforeRestored      bool               `json:"before_restored"`
	ContainersPreserved bool               `json:"containers_preserved"`
}

// MachineRestart is a read-only selection until Restore receives the machine
// lease. Only a published exact Before and its positively bound producer
// intent can reconstruct this producer; JSON facts alone are insufficient.
type MachineRestart struct {
	mu              sync.Mutex
	options         Options
	before          MachineBefore
	membership      *machineMembershipBinding
	target          *installcoord.Target
	auxiliary       []*installcoord.Target
	auxiliaryIssued map[string]safeio.EmptyDirectoryProof
	ancestor        *safeio.Store
	ancestorMeta    *safeio.MetadataVersion
	source          installownership.Report
	selected        *selected
	controller      *controllerSelection
	op              *operation
	view            *recoveryView
	historical      []*wire
	prepared        *installcoord.PreparedTarget
	participant     *MachineParticipant
	active          *selected
	state           string
	outcome         MachineOutcome
	restored        bool
	closed          bool
	sourceBorrowed  bool
}

func (*MachineRestart) String() string   { return "machine unit restart (sealed)" }
func (*MachineRestart) GoString() string { return "machine unit restart (sealed)" }

// SelectMachineRestart performs no preparation, lock creation or mutation.
// The caller first authenticates its canonical machine index, then passes the
// exact unit Before publication referenced by that index. Legacy experimental
// unbound producer transactions are refused rather than adopted.
func SelectMachineRestart(ctx context.Context, options Options, control *safeio.Store, beforeProof safeio.PublicationProof) (out *MachineRestart, returned error) {
	return SelectMachineRestartWithNamespaces(ctx, options, control, beforeProof, nil, nil)
}

// SelectMachineRestartWithNamespaces checks issued directories against the
// original primary and auxiliary Before selections of the machine journal.
func SelectMachineRestartWithNamespaces(ctx context.Context, options Options, control *safeio.Store, beforeProof safeio.PublicationProof, issued *safeio.EmptyDirectoryProof, auxiliaryIssued map[string]safeio.EmptyDirectoryProof) (out *MachineRestart, returned error) {
	o, err := machineOptions(ctx, options, true)
	if err != nil || control == nil {
		return nil, errors.Join(ErrConflict, err)
	}
	match := machineBeforeName.FindStringSubmatch(beforeProof.Path)
	if len(match) != 2 {
		return nil, ErrConflict
	}
	facts := MachineMembership{OperationID: match[1], Before: beforeProof}
	if err := validateMachineMembership(&facts); err != nil {
		return nil, err
	}
	raw, input, err := control.SelectPublicationInput(ctx, beforeProof, beforeProof.Path, 16*maxMetadataBytes)
	if err != nil {
		return nil, err
	}
	r := &MachineRestart{options: o, membership: &machineMembershipBinding{facts: facts, store: control, input: input, raw: raw}}
	r.outcome.Result = Result{Format: Format, Action: o.Action, Status: "BLOCKED", Capability: "SKILLS_ONLY", Tool: o.Tool, Scope: o.Scope, Mode: o.Mode, RequestedMode: o.Mode, Root: o.Root, TargetRoot: o.TargetRoot, RuntimeActivation: "unknown", HostAssociation: "unknown", Postflight: "not-run", ContainersPreserved: true}
	out = r
	defer func() {
		if returned != nil {
			returned = errors.Join(r.restartFailure(ctx, returned), r.Close())
			out = nil
		}
	}()
	if err := strictjson.DecodeBounded(raw, &r.before, 16*maxMetadataBytes); err != nil {
		return nil, err
	}
	b := r.before
	if b.Format != "tenetora-go-machine-unit-before-v1" || b.Tool != o.Tool || b.Scope != o.Scope ||
		b.TargetRoot != o.TargetRoot || b.Namespace.Path != o.TargetRoot || b.Present != b.Namespace.Present ||
		b.PrivatePreparation != "none" || !nativeIDPattern.MatchString(b.Namespace.AncestorID) ||
		!hashPattern.MatchString(b.SourceSnapshotSHA256) || !validSource(b.DesiredSource) {
		return nil, ErrConflict
	}
	r.auxiliary, err = recaptureMachineAuxiliary(ctx, o, b.AuxiliaryNamespaces, auxiliaryIssued)
	if err != nil {
		return nil, err
	}
	r.auxiliaryIssued = auxiliaryIssued
	r.options.machineAuxiliary = r.auxiliary
	if o.MachineSourceReport != nil {
		r.source = *o.MachineSourceReport
		r.sourceBorrowed = true
	} else {
		r.source, err = installownership.Inspect(ctx, installownership.Options{Home: o.Homes.RuntimeHome})
		if err != nil {
			return nil, err
		}
	}
	if err := verifyMachineExecutor(ctx, r.source, o.MachineUpgrade); err != nil {
		return nil, err
	}
	desired := machineDesiredIdentity(r.source, o.MachineUpgrade)
	if desired != b.DesiredSource || r.source.SnapshotSHA256 != b.SourceSnapshotSHA256 {
		return nil, ErrConflict
	}
	r.target, err = installcoord.Capture(ctx, o.TargetRoot)
	if err != nil {
		return nil, err
	}
	currentTarget, err := r.target.Facts()
	if err != nil || currentTarget.Path != b.TargetRoot || b.Present && (!currentTarget.Present || currentTarget.TargetID != b.Namespace.TargetID) {
		return nil, errors.Join(ErrConflict, err)
	}
	if !filepath.IsAbs(b.Namespace.Ancestor) || !inside(b.Namespace.Ancestor, b.TargetRoot) {
		return nil, ErrConflict
	}
	r.ancestor, err = safeio.OpenInput(b.Namespace.Ancestor)
	if err != nil || r.ancestor.Path() != b.Namespace.Ancestor {
		return nil, errors.Join(ErrConflict, err)
	}
	r.ancestorMeta, err = r.ancestor.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	a, err := r.ancestorMeta.Facts()
	if err != nil || a.NativeID != b.Namespace.AncestorID || a.Kind != "directory" {
		return nil, errors.Join(ErrConflict, err)
	}
	if b.Present {
		if len(b.Namespace.Missing) != 0 || b.Namespace.TargetID != b.Namespace.AncestorID || b.Namespace.Ancestor != b.TargetRoot {
			return nil, ErrConflict
		}
	} else {
		if len(b.Namespace.Missing) == 0 || filepath.Join(append([]string{b.Namespace.Ancestor}, b.Namespace.Missing...)...) != b.TargetRoot || b.Namespace.TargetID != "" || len(b.CurrentReceipt) != 0 {
			return nil, ErrConflict
		}
		for _, part := range b.Namespace.Missing {
			if err := safeio.ValidateComponent(part); err != nil {
				return nil, err
			}
		}
	}
	r.options.machineMembership = r.membership
	locator, locatorErr := r.selectLocator(ctx)
	if locatorErr != nil {
		return nil, locatorErr
	}
	if locator != nil && (!currentTarget.Present || currentTarget.TargetID != locator.Binding.TargetID) {
		return nil, fmt.Errorf("machine locator target changed: %w", ErrRecovery)
	}
	coldTarget := !b.Present && (machineCodexProjectRoute(r.options) || b.ZCodeNewProfile)
	if issued != nil && (!coldTarget || len(b.Namespace.Missing) != 1 ||
		issued.Path != b.Namespace.Missing[0] || issued.ParentID != b.Namespace.AncestorID ||
		!nativeIDPattern.MatchString(issued.NativeID) || safeio.ValidateComponent(issued.Temporary) != nil ||
		!idPattern.MatchString(strings.TrimPrefix(issued.Temporary, ".tenetora-mode-dir-")) ||
		currentTarget.Present && currentTarget.TargetID != issued.NativeID) {
		return nil, fmt.Errorf("issued project directory does not match the original namespace: %w", ErrRecovery)
	}
	if coldTarget && currentTarget.Present && locator == nil && issued == nil {
		return nil, fmt.Errorf("appeared project directory has no machine publication record: %w", ErrRecovery)
	}

	if !currentTarget.Present {
		if b.Present {
			return nil, ErrConflict
		}
		if err := r.validateAbsentBefore(ctx, nil); err != nil {
			return nil, err
		}
		r.state = "original-absent"
		return r, r.checkBasic(ctx)
	}
	r.selected, err = selectUnitPhase(machineSelectionContext(ctx, nil), r.options, true)
	if err != nil {
		return nil, fmt.Errorf("select recorded installation unit: %w", err)
	}
	if err := r.validateBefore(ctx, r.selected); err != nil {
		return nil, fmt.Errorf("verify original installation unit snapshot: %w", err)
	}
	r.op, err = r.selected.readOperationReadonly(ctx)
	if errors.Is(err, safeio.ErrFixedPending) {
		r.controller, err = r.selected.selectController(ctx)
		if err != nil {
			return nil, err
		}
		eligible := false
		for name, w := range r.controller.inputs {
			if !strings.HasSuffix(name, "/intent.json") {
				continue
			}
			var i intent
			if strictjson.Decode(w.raw, &i) == nil && r.matchesMembership(i.MachineMembership) {
				if terminalWire := r.controller.inputs[r.selected.terminalPath(i.ID)]; terminalWire != nil && terminalWire.present {
					terminal, terminalErr := r.selected.decodeTerminal(terminalWire.raw, i.ID, i, digest(w.raw))
					if terminalErr == nil && terminal.Status == "committed" {
						if i.MachineRestore == nil && i.Source == b.DesiredSource && i.PreviousReceiptSHA256 == optionalDigest(b.CurrentReceipt) {
							r.outcome.Changed, r.outcome.PriorCommitObserved = true, true
							r.outcome.Result.OperationCommitted = true
							r.outcome.Result.TransactionID = i.ID
							r.outcome.Result.Version = b.DesiredSource.Version
						} else if i.MachineRestore != nil && bytes.Equal(i.MachineRestore.Before, b.CurrentReceipt) {
							r.outcome.CompensationCommitted = true
						}
					}
				}
				if i.MachineRestore == nil {
					eligible = eligible || i.Source == b.DesiredSource && i.PreviousReceiptSHA256 == optionalDigest(b.CurrentReceipt) && r.matchesIssuedResources(ctx, r.selected, i)
				} else {
					eligible = eligible || bytes.Equal(i.MachineRestore.Before, b.CurrentReceipt)
				}
			}
		}
		if !eligible || locator == nil {
			return nil, ErrRecovery
		}
		r.state = "controller-pending"
		r.outcome.Result.RecoveryRequired = true
		return r, r.checkSelected(ctx)
	}
	if err != nil {
		return nil, err
	}
	if r.op == nil {
		if (!b.Present && (!coldTarget || issued == nil)) || len(b.CurrentReceipt) != 0 {
			return nil, fmt.Errorf("recorded unit has no controller or authorized empty target: %w", ErrRecovery)
		}
		if err := r.verifyOriginalFiles(ctx, r.selected); err != nil {
			return nil, err
		}
		if err := r.selected.checkInitialMachineBeforeResources(ctx, r.before); err != nil {
			return nil, err
		}
		r.state = "original-empty"
		return r, r.checkSelected(ctx)
	}
	r.view, r.state, err = r.qualifyOperation(ctx, r.selected, r.op)
	if err != nil {
		return nil, fmt.Errorf("qualify recorded installation unit operation: %w", err)
	}
	if r.state == "issued" || r.state == "restoration" || r.state == "restored" {
		r.outcome.Changed, r.outcome.PriorCommitObserved = true, true
		r.outcome.Result.OperationCommitted = true
		r.outcome.Result.TransactionID = r.view.current.TransactionID
		r.outcome.Result.Version = b.DesiredSource.Version
		r.outcome.Result.Status = "PARTIAL"
		r.outcome.Result.RecoveryRequired = true
	}
	if r.state == "issued-pending" {
		r.outcome.Result.RecoveryRequired = true
	}
	return r, r.checkSelected(ctx)
}

func (r *MachineRestart) matchesIssuedResources(ctx context.Context, s *selected, i intent) bool {
	cursor := s.options.Tool == "cursor" && !s.runtimeShadow()
	dsh := s.dsh != nil && s.dsh.mode == "native"
	if s.machineClaudeNative() {
		expected, err := s.machineDesiredResources(ctx, r.before.DesiredSource)
		return err == nil && s.machineClaudeIssued(i.Claude, r.before) &&
			s.validateClaudeIntent(i) == nil && s.checkMachineNativeResources(i, expected) && s.validateClaudeBefore(ctx, i) == nil
	}
	if s.machineCodexNative() {
		expected, err := s.machineDesiredResources(ctx, r.before.DesiredSource)
		project := i.CodexProject == nil
		if s.machineCodexProject() {
			project = s.machineCodexProjectIssued(i.CodexProject, r.before) && s.validateCodexProjectBefore(ctx, i) == nil
		}
		return err == nil && s.machineCodexIssued(i.Codex, r.before) && project && i.CodexAdoption == nil &&
			s.validateCodexIntent(i) == nil && s.checkMachineNativeResources(i, expected) && s.validateCodexBefore(ctx, i) == nil
	}
	if s.machineCodexProject() {
		expected, err := s.machineDesiredResources(ctx, r.before.DesiredSource)
		return err == nil && s.machineCodexProjectIssued(i.CodexProject, r.before) && i.Codex == nil && machineCodexAdoptionIssued(i.CodexAdoption, r.before.CodexAdoption) &&
			s.checkMachineNativeResources(i, expected) && s.validateCodexProjectBefore(ctx, i) == nil
	}
	if s.zcode != nil {
		expected, err := s.machineDesiredResources(ctx, r.before.DesiredSource)
		return err == nil && s.machineZcodeIssued(i.ZCode, r.before) &&
			s.validateZcodeIntent(i) == nil && s.checkMachineNativeResources(i, expected) && s.validateZcodeBefore(ctx, i) == nil
	}
	if s.options.Tool == "cursor" && s.options.MachineRoleDemotion {
		before, err := s.decodeReceipt(r.before.CurrentReceipt)
		return err == nil && i.Cursor != nil && r.before.CursorBefore.matches(i.Cursor.Before) &&
			sameResourceVersions(i.Resources, s.resources) && s.validateCursorRetirementBefore(ctx, i, before) == nil
	}
	if !cursor && !dsh {
		if i.Lifecycle == nil || len(r.before.CurrentReceipt) == 0 || allLifecycleCopies(i.Lifecycle) {
			return sameResourceVersions(i.Resources, s.resources)
		}
		prior, err := s.decodeReceipt(r.before.CurrentReceipt)
		if err != nil || s.lifecycle == nil {
			return false
		}
		expected := *s
		modes := *s.lifecycle
		modes.Skills = slices.Clone(modes.Skills)
		expected.lifecycle = &modes
		expected.resources = slices.Clone(s.resources)
		return expected.observeLifecycleGeneration(prior) == nil && sameLifecycleModes(i.Lifecycle, expected.lifecycle) &&
			sameResourceVersions(i.Resources, expected.resources)
	}
	if !s.controllerResourcesMatch(i, s.resources) {
		return false
	}
	if cursor && (i.Cursor == nil || !r.before.CursorBefore.matches(i.Cursor.Before)) ||
		dsh && (i.DSH == nil || !r.before.DSHPatchBefore.matches(i.DSH.Before)) {
		return false
	}
	var before receipt
	if len(r.before.CurrentReceipt) > 0 {
		var err error
		before, err = s.decodeReceipt(r.before.CurrentReceipt)
		if err != nil {
			return false
		}
	}
	if dsh {
		return s.validateDSHBefore(ctx, i, before) == nil
	}
	return s.validateCursorBefore(ctx, i, before) == nil
}

func (r *MachineRestart) Target() *installcoord.Target { return r.target }

func (r *MachineRestart) Targets() []*installcoord.Target {
	return append([]*installcoord.Target{r.target}, r.auxiliary...)
}

func (r *MachineRestart) Facts() MachineRestartFacts {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.before
	return MachineRestartFacts{Before: MachineBeforeFacts{Format: b.Format, Tool: b.Tool, Scope: b.Scope, TargetRoot: b.TargetRoot, Present: b.Present, UnitID: b.UnitID, ResourceCount: len(b.Resources), BeforeSHA256: digest(r.membership.raw), CurrentReceiptSHA256: optionalDigest(b.CurrentReceipt)}, State: r.state, BeforeRestored: r.restored, ContainersPreserved: true}
}

func (r *MachineRestart) matchesMembership(value *MachineMembership) bool {
	return value != nil && *value == r.membership.facts
}

func (r *MachineRestart) checkBasic(ctx context.Context) error {
	if r.closed {
		return fs.ErrClosed
	}
	if err := r.membership.check(ctx); err != nil {
		return err
	}
	if err := r.target.Check(ctx); err != nil {
		return err
	}
	if err := checkMachineAuxiliary(ctx, r.auxiliary, nil, nil); err != nil {
		return err
	}
	if err := r.ancestorMeta.CheckDirectory(ctx, r.ancestor, "."); err != nil {
		return err
	}
	return machineCheckSource(ctx, r.source, r.options.Homes.RuntimeHome)
}

func (r *MachineRestart) checkSelected(ctx context.Context) error {
	if err := r.checkBasic(ctx); err != nil {
		return err
	}
	if r.selected != nil {
		if err := r.selected.checkRoots(ctx, true); err != nil {
			return err
		}
	}
	if r.controller != nil {
		if err := r.controller.check(ctx, r.selected); err != nil {
			return err
		}
	}
	if r.op != nil && r.op.wire != nil && r.op.wire.version != nil {
		if err := r.op.wire.version.Check(ctx, r.selected.home, r.selected.operationPath); err != nil {
			return err
		}
	}
	if r.view != nil {
		if err := r.view.check(ctx, r.selected); err != nil {
			return err
		}
	}
	for _, w := range r.historical {
		if w.version != nil {
			if err := w.version.Check(ctx, r.selected.home, w.path); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *MachineRestart) Close() (returned error) {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.participant != nil {
		returned = errors.Join(returned, r.participant.Close())
	}
	if r.active != nil && (r.participant == nil || r.participant.active != r.active) {
		returned = errors.Join(returned, r.active.closeMachineSelection())
	}
	returned = errors.Join(returned, closeRestartView(r.view))
	if r.op != nil {
		returned = errors.Join(returned, closeTransferWire(r.op.wire))
	}
	if r.controller != nil {
		r.controller.close()
	}
	for _, w := range r.historical {
		returned = errors.Join(returned, closeTransferWire(w))
	}
	r.options.codexAdoptionWitness.close()
	if !r.sourceBorrowed {
		returned = errors.Join(returned, r.source.Close())
	}
	returned = errors.Join(returned, r.selected.closeMachineSelection(), r.prepared.Close(), r.target.Close(), r.membership.close())
	returned = errors.Join(returned, closeMachineAuxiliary(r.auxiliary))
	if r.ancestorMeta != nil {
		returned = errors.Join(returned, r.ancestorMeta.Close())
	}
	if r.ancestor != nil {
		returned = errors.Join(returned, r.ancestor.Close())
	}
	return returned
}

func (r *MachineRestart) validateAbsentBefore(ctx context.Context, s *selected) error {
	b := r.before
	if len(b.OperationRaw) != 0 || len(b.IntentRaw) != 0 || len(b.TerminalRaw) != 0 || len(b.CurrentReceipt) != 0 || b.Source != (sourceIdentity{}) {
		return ErrConflict
	}
	if b.ClaudeNative && !b.Present {
		if !claudeGlobal(b.Tool, b.Scope) || len(b.Resources) != 0 || len(b.ClaudeDocuments) != 0 || s != nil && !s.machineClaudeNative() {
			return ErrConflict
		}
		return nil
	}
	if b.CodexNative && !b.Present {
		if !codexGlobal(b.Tool, b.Scope) || len(b.Resources) != 0 || b.CodexConfig != nil || s != nil && !s.machineCodexNative() {
			return ErrConflict
		}
		return nil
	}
	if machineCodexProjectRoute(r.options) && !b.Present {
		if len(b.Resources) != 0 || b.CodexProjectHook != nil || len(b.CodexProjectConfigs) == 0 {
			return ErrConflict
		}
		if s != nil {
			if !s.machineCodexProject() {
				return ErrConflict
			}
			return s.checkMachineCodexProject(ctx, b, false)
		}
		actual, err := observeMissingMachineCodexProject(ctx, r.options)
		if err != nil || !reflect.DeepEqual(actual, b.CodexProjectConfigs) {
			return errors.Join(ErrConflict, err)
		}
		return nil
	}
	if zcodeGlobal(b.Tool, b.Scope) && !b.Present {
		if b.ZCodeNewProfile {
			if !machineZcodeProfileRoute(r.options) || len(b.Resources) != 0 || len(b.ZCodeDocuments) > 1 || s != nil && s.zcode == nil {
				return ErrConflict
			}
			if s == nil {
				actual, err := observeMissingMachineZcodeProfile(ctx, r.options)
				if err != nil || !reflect.DeepEqual(actual, b.ZCodeDocuments) {
					return errors.Join(ErrConflict, err)
				}
			}
			return nil
		}
		if len(b.Resources) != 0 || len(b.ZCodeDocuments) != 0 || s != nil && s.zcode == nil {
			return ErrConflict
		}
		return nil
	}
	var resources []resource
	var err error
	if s != nil && s.machineUsesSelectedResources() {
		resources, err = s.machineDesiredResources(ctx, b.DesiredSource)
	} else {
		resources, err = machineAbsentResources(ctx, r.options, b.DesiredSource)
	}
	if err != nil || len(resources) != len(b.Resources) {
		return errors.Join(ErrConflict, err)
	}
	seen := map[string]bool{}
	for _, v := range b.Resources {
		if v.Present || v.Proof != nil || v.SHA256 != "" || v.Mode != 0 || len(v.Content) != 0 || seen[v.Path] {
			return ErrConflict
		}
		seen[v.Path] = true
	}
	for _, v := range resources {
		if !seen[v.Path] {
			return ErrConflict
		}
	}
	return nil
}

func (r *MachineRestart) validateBefore(ctx context.Context, s *selected) error {
	b := r.before
	if b.CodexAdoption != nil {
		if !s.machineCodexProject() || !codexCanonicalGlobal(s.options) || len(b.CodexAdoption.Before)+len(b.CodexAdoption.Links) != 0 {
			return ErrConflict
		}
		witness, err := s.selectCodexAdoptionWitness(ctx, b.CodexAdoption)
		if err != nil {
			return err
		}
		r.options.codexAdoptionWitness = witness
		s.options.codexAdoptionWitness = witness
	}
	if b.UnitID != "" && (b.UnitID != s.binding.UnitID || b.UnitDirectory != s.unitDir || b.CurrentPath != s.currentPath || b.OperationPath != s.operationPath) {
		return ErrConflict
	}
	if s.dsh != nil && s.dsh.mode == "native" {
		if b.DSHManifest == nil {
			return ErrConflict
		}
		if err := b.DSHManifest.check(ctx, s.target, s.dsh.manifest, dshintegration.MaxProfileBytes); err != nil {
			return err
		}
	} else if b.DSHManifest != nil || b.DSHPatchBefore != nil {
		return ErrConflict
	}
	if s.machineClaudeNative() != b.ClaudeNative || len(b.ClaudeDocuments) > 3 || !b.ClaudeNative && len(b.ClaudeDocuments) != 0 {
		return ErrConflict
	}
	if s.machineCodexNative() != b.CodexNative || !b.CodexNative && b.CodexConfig != nil {
		return ErrConflict
	}
	if err := s.checkMachineCodexProject(ctx, b, false); err != nil {
		return err
	}
	if len(b.ZCodeDocuments) > 2 || s.zcode == nil && len(b.ZCodeDocuments) != 0 {
		return ErrConflict
	}
	if len(b.CurrentReceipt) == 0 {
		return r.validateAbsentBefore(ctx, s)
	}
	prior, err := s.decodeReceipt(b.CurrentReceipt)
	if err != nil || b.UnitID != s.binding.UnitID {
		return errors.Join(ErrConflict, err)
	}
	if b.ZCodeMissingCache && (s.zcode == nil || !s.options.Force || !s.validZcodeSpec(prior.ZCode, prior.Source)) {
		return ErrConflict
	}
	if machineRuntimeScope(r.options) && !emptyRestoredLifecycle(prior) && !s.sameRuntimeRole(prior.Runtime) &&
		!s.canPromoteMachineShadow(prior) && !s.canDemoteMachineRuntime(prior) {
		return ErrConflict
	}
	if len(prior.Links) != 0 {
		if err := s.checkLinkedMachineTopology(ctx, prior); err != nil && !s.machineLinkToCopy(prior) &&
			!((s.machineClaudeNative() || s.machineCodexNative()) && s.machineConvertsMarketplaceFallback(prior)) {
			return err
		}
	} else if !allLifecycleCopies(prior.Lifecycle) {
		return ErrConflict
	}
	if prior.Source != b.Source && !(prior.MachineRestore != nil && len(prior.Resources) == 0 && b.Source == (sourceIdentity{})) {
		return ErrConflict
	}
	old, err := s.decodeOperation(b.OperationRaw)
	if err != nil || old.ID != prior.TransactionID || !bytes.Equal(encode(old.Proposal), b.CurrentReceipt) {
		return errors.Join(ErrConflict, err)
	}
	i, err := s.decodeIntent(b.IntentRaw, old.ID)
	if err != nil || digest(b.IntentRaw) != old.IntentSHA256 || s.operationIntent(&old, i) != nil {
		return errors.Join(ErrConflict, err)
	}
	t, err := s.decodeTerminal(b.TerminalRaw, old.ID, i, digest(b.IntentRaw))
	if err != nil || t.Status != "committed" || t.ReceiptSHA256 != digest(b.CurrentReceipt) {
		return errors.Join(ErrConflict, err)
	}
	for _, item := range []struct {
		name string
		raw  []byte
	}{{s.intentPath(old.ID), b.IntentRaw}, {s.terminalPath(old.ID), b.TerminalRaw}} {
		w, err := readWire(ctx, s.home, item.name)
		if err != nil {
			return err
		}
		r.historical = append(r.historical, w)
		if !w.present || !bytes.Equal(w.raw, item.raw) {
			return ErrConflict
		}
	}
	proofs := map[string]safeio.PublicationProof{}
	for _, p := range prior.Resources {
		proofs[p.Path] = p
	}
	expected, err := s.machineDesiredResources(ctx, b.DesiredSource)
	if err != nil {
		return err
	}
	if emptyRestoredLifecycle(prior) && !s.machineUsesSelectedResources() {
		expected, err = machineAbsentResources(ctx, r.options, b.DesiredSource)
		if err != nil {
			return err
		}
	}
	wanted := make(map[string]bool, len(expected)+len(proofs))
	for _, v := range expected {
		wanted[v.Path] = true
	}
	for name := range proofs {
		wanted[name] = true
	}
	if len(b.Resources) != len(wanted) {
		return ErrConflict
	}
	seen := map[string]bool{}
	priorView := s.zcodeRecordView(prior.Binding, prior.Source, prior.ZCode)
	for _, v := range b.Resources {
		if !wanted[v.Path] || (!s.validPath(v.Path) && !(v.Present && priorView.validPath(v.Path))) || seen[v.Path] {
			return ErrConflict
		}
		seen[v.Path] = true
		p, present := proofs[v.Path]
		if s.machineAuthoredDocument(v.Path) || b.ZCodeMissingCache {
			present = false
		}
		if v.Present != present {
			return ErrConflict
		}
		if present {
			if v.Proof == nil || *v.Proof != p || v.SHA256 != p.SHA || v.Mode != p.Mode || digest(v.Content) != p.SHA {
				return ErrConflict
			}
		} else if v.Proof != nil || v.SHA256 != "" || v.Mode != 0 || len(v.Content) != 0 {
			return ErrConflict
		}
	}
	for _, v := range expected {
		if !seen[v.Path] {
			return ErrConflict
		}
	}
	return nil
}

func (r *MachineRestart) verifyOriginalFiles(ctx context.Context, s *selected) error {
	if err := s.checkMachineClaude(ctx, r.before); err != nil {
		return err
	}
	if err := s.checkMachineCodex(ctx, r.before); err != nil {
		return err
	}
	if err := s.checkMachineCodexProject(ctx, r.before, true); err != nil {
		return err
	}
	if err := s.checkMachineZcode(ctx, r.before); err != nil {
		return err
	}
	if r.before.CodexAdoption != nil {
		if err := s.checkInitialMachineBeforeResources(ctx, r.before); err != nil {
			return err
		}
	}
	if len(r.before.CurrentReceipt) != 0 {
		prior, err := s.decodeReceipt(r.before.CurrentReceipt)
		if err != nil {
			return err
		}
		for _, link := range prior.Links {
			if err := s.target.CheckSymlink(ctx, link); err != nil {
				return err
			}
		}
	}
	for _, v := range r.before.Resources {
		if s.machineCodexAdoptedPath(v.Path, r.before.CodexAdoption) ||
			r.before.CodexAdoption != nil && s.machineAdoptionCopyChild(v.Path) {
			continue
		}
		if s.machineNativeDocument(v.Path) {
			continue
		}
		if s.cursorHooks(v.Path) {
			if err := r.before.CursorBefore.check(ctx, s.target, v.Path, s.resourceLimit(v.Path)); err != nil {
				return err
			}
			continue
		}
		if s.dshPatch(v.Path) {
			if err := r.before.DSHPatchBefore.check(ctx, s.target, v.Path, s.resourceLimit(v.Path)); err != nil {
				return err
			}
			continue
		}
		if v.Present {
			if v.Proof == nil {
				return ErrConflict
			}
			if err := s.target.CheckPublication(ctx, *v.Proof); err != nil {
				return err
			}
		} else if _, err := s.target.EntryKind(v.Path); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrRecovery, err)
		}
	}
	current, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return err
	}
	defer current.close()
	if !bytes.Equal(current.raw, r.before.CurrentReceipt) || current.present != (len(r.before.CurrentReceipt) > 0) {
		return ErrRecovery
	}
	return s.checkRoots(ctx, true)
}

func (r *MachineRestart) qualifyOperation(ctx context.Context, s *selected, op *operation) (view *recoveryView, state string, returned error) {
	r.observeKnownTerminals(ctx)
	v, err := s.selectRecovery(ctx, op)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if returned != nil {
			v.close()
		}
	}()
	i, err := s.decodeIntent(v.intentWire.raw, op.ID)
	if err != nil {
		return nil, "", err
	}
	if op.ID == r.beforeCurrentID(s) && bytes.Equal(op.wire.raw, r.before.OperationRaw) && bytes.Equal(v.currentRaw, r.before.CurrentReceipt) && v.terminalPresent && v.terminal.Status == "committed" && !v.pending {
		if err := r.verifyOriginalFiles(ctx, s); err != nil {
			return nil, "", err
		}
		return v, "original", nil
	}
	if !r.matchesMembership(i.MachineMembership) {
		return nil, "", ErrRecovery
	}
	locator, locatorErr := r.selectLocator(ctx)
	if locatorErr != nil || locator == nil || locator.Binding != s.binding {
		return nil, "", errors.Join(ErrRecovery, locatorErr)
	}
	if i.MachineRestore == nil {
		if op.Source != r.before.DesiredSource || !bytes.Equal(op.PreviousReceipt, r.before.CurrentReceipt) || !r.matchesIssuedResources(ctx, s, i) {
			return nil, "", ErrConflict
		}
		if v.terminalPresent && v.terminal.Status == "aborted" && op.Status == "rolled-back" {
			if err := r.verifyOriginalFiles(ctx, s); err != nil {
				return nil, "", err
			}
			return v, "original", nil
		}
		if v.terminalPresent && v.terminal.Status == "committed" && !v.pending {
			return v, "issued", nil
		}
		return v, "issued-pending", nil
	}
	if !bytes.Equal(i.MachineRestore.Before, r.before.CurrentReceipt) {
		return nil, "", ErrConflict
	}
	issued, _, err := s.machineRestorePair(i.MachineRestore)
	if err != nil || issued.Source != r.before.DesiredSource {
		return nil, "", errors.Join(ErrConflict, err)
	}
	w, err := readWire(ctx, s.home, s.intentPath(issued.TransactionID))
	if err != nil {
		return nil, "", err
	}
	defer w.close()
	issuedIntent, err := s.decodeIntent(w.raw, issued.TransactionID)
	if err != nil || !r.matchesMembership(issuedIntent.MachineMembership) || issuedIntent.PreviousReceiptSHA256 != optionalDigest(r.before.CurrentReceipt) || !r.matchesIssuedResources(ctx, s, issuedIntent) {
		return nil, "", errors.Join(ErrConflict, err)
	}
	if v.terminalPresent && v.terminal.Status == "committed" && !v.pending {
		return v, "restored", nil
	}
	if err := s.checkMachineRestoreProgress(ctx, op); err != nil {
		return nil, "", err
	}
	return v, "restoration", nil
}

func (r *MachineRestart) beforeCurrentID(s *selected) string {
	if len(r.before.CurrentReceipt) == 0 {
		return ""
	}
	old, err := s.decodeReceipt(r.before.CurrentReceipt)
	if err != nil {
		return ""
	}
	return old.TransactionID
}

func (r *MachineRestart) originalInputs() []machineInput {
	var inputs []machineInput
	for _, v := range r.before.Resources {
		if v.Present && v.Proof != nil {
			inputs = append(inputs, machineInput{proof: *v.Proof, raw: slices.Clone(v.Content)})
		}
	}
	return inputs
}

package installunit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func digest(raw []byte) string { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func encode(value any) []byte  { raw, _ := json.Marshal(value); return append(raw, '\n') }
func checkpoint(ctx context.Context, o Options, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.Checkpoint != nil {
		return o.Checkpoint(ctx, name)
	}
	return nil
}

// Only forward publication uses this fence. Recovery journal observation and
// compensation retain their original checks and cleanup rights.
func forwardCheckpoint(ctx context.Context, o Options, name string) error {
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if err := checkpoint(ctx, o, name); err != nil {
		return err
	}
	return environmentstatus.SDKQueryRecovery(ctx)
}

type selected struct {
	machinePrepared                     *installcoord.PreparedTarget // Borrowed original in-process namespace continuation.
	options                             Options
	home, target                        *safeio.Store
	homeRoot, targetRoot                *safeio.MetadataVersion
	source                              installownership.Report
	binding                             binding
	unitDir, currentPath, operationPath string
	resources                           []resource
	materialized                        bool
	controllerRecovered                 bool
	executionIdentity                   sourceIdentity
	cursor                              *cursorInput
	claude                              *claudeInput
	codexProject                        *codexProjectInput
	codexAdoption                       *codexProfileAdoption
	codex                               *codexInput
	zcode                               *zcodeInput
	dsh                                 *dshInput
	lifecycle                           *lifecycleModes
	modeChanges                         []lifecycleModeChange
	lifecyclePrior                      *receipt
	unlockHome, unlockTarget            func() error
	unlockRuntime                       func() error
}

func (s *selected) close() {
	if s.dsh != nil {
		s.dsh.close()
	}
	if s.zcode != nil {
		s.zcode.close()
	}
	if s.codexAdoption != nil {
		s.codexAdoption.close()
		s.codexAdoption = nil
	}
	if s.options.codexProjectLayout != nil && s.options.codexProjectLayout.Legacy != nil {
		s.options.codexProjectLayout.Legacy.close()
		s.options.codexProjectLayout.Legacy = nil
	}
	if s.codexProject != nil {
		s.codexProject.close()
	}
	if s.codex != nil {
		s.codex.close()
	}
	if s.claude != nil {
		s.claude.close()
	}
	if s.cursor != nil {
		s.cursor.close()
	}
	if s.unlockHome != nil {
		_ = s.unlockHome()
	}
	if s.unlockTarget != nil {
		_ = s.unlockTarget()
	}
	if s.unlockRuntime != nil {
		_ = s.unlockRuntime()
	}
	_ = s.source.Close()
	if s.homeRoot != nil {
		_ = s.homeRoot.Close()
	}
	if s.targetRoot != nil {
		_ = s.targetRoot.Close()
	}
	if s.home != nil {
		_ = s.home.Close()
	}
	if s.target != nil {
		_ = s.target.Close()
	}
}

func selectUnit(ctx context.Context, o Options) (result *selected, returned error) {
	return selectUnitPhase(ctx, o, false)
}

func selectUnitPhase(ctx context.Context, o Options, readonly bool) (result *selected, returned error) {
	return selectUnitPhaseMode(ctx, o, readonly, false)
}

// Recovery observation establishes namespace absence before considering SDK
// peers. Other read-only consumers and all writers retain their original peer
// checks; no absence observation authorizes adopting those peers.
func selectRecoveryAssessmentUnit(ctx context.Context, o Options) (result *selected, returned error) {
	return selectUnitPhaseMode(ctx, o, true, true)
}

func selectUnitPhaseMode(ctx context.Context, o Options, readonly, recoveryObservation bool) (result *selected, returned error) {
	if o.Tool == "codex" && o.CodexHooks == "off" && o.codexOldProfile == nil && !o.CodexProjectCompanion {
		_, found, err := CodexProjectRemovalTarget(ctx, o)
		if err != nil {
			return nil, err
		}
		if found {
			o.codexProjectMode = "off"
		}
	}
	if o.Action == "" {
		o.Action = "install"
	}
	if !slices.Contains([]string{"install", "update"}, o.Action) || !slices.Contains([]string{"copy", "symlink", "auto"}, o.Mode) || runtime.GOOS == "windows" && !windowsLifecycleRequest(o) {
		return nil, ErrUnsupported
	}
	if err := unitContract(o.Tool, o.Scope); err != nil {
		return nil, err
	}
	if err := validateCodexHooksRequest(o); err != nil {
		return nil, err
	}
	if err := validateRuntimeRequest(o); err != nil {
		return nil, err
	}
	if o.Now.IsZero() {
		return nil, errors.New("installation requires an explicit clock")
	}
	homes, err := installregistry.ResolveHomes(installregistry.Config{UserHome: o.Homes.UserHome, OSUserHome: o.Homes.OSUserHome, RuntimeHome: o.Homes.RuntimeHome, RegistryHome: o.Homes.RegistryHome})
	if err != nil {
		return nil, err
	}
	o.Homes = homes
	o.Root, err = installregistry.NormalizePath(o.Root, homes.UserHome)
	if err != nil {
		return nil, err
	}
	if (o.Scope == "project" || codexProject(o)) && installregistry.IsReservedProjectRoot(o.Root, homes) {
		return nil, ErrConflict
	}
	if codexProject(o) && (inside(homes.RuntimeHome, o.Root) || inside(homes.RegistryHome, o.Root)) {
		return nil, ErrConflict
	}
	if codexProject(o) && o.Scope == "project" {
		o.codexProjectLayout, err = selectCodexProjectLayout(ctx, o)
		defer func() {
			if returned != nil && o.codexProjectLayout != nil && o.codexProjectLayout.Legacy != nil {
				o.codexProjectLayout.Legacy.close()
				o.codexProjectLayout.Legacy = nil
			}
		}()
		if err != nil {
			return nil, err
		}
	}
	if err := routeCodexCanonicalNative(ctx, &o); err != nil {
		return nil, err
	}
	o.TargetRoot, err = selectedTarget(o)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		if err := windowsLifecycleTarget(o); err != nil {
			return nil, err
		}
	}
	if o.TargetRoot == homes.RuntimeHome || inside(homes.RuntimeHome, o.TargetRoot) || o.TargetRoot == filepath.Dir(o.TargetRoot) {
		return nil, ErrConflict
	}
	parent := filepath.Dir(o.TargetRoot)
	if codexProject(o) {
		parent, err = codexProjectStoreParent(o)
		if err != nil {
			return nil, err
		}
	}
	if zcodeGlobal(o.Tool, o.Scope) {
		parent, err = zcodeStoreParent(ctx, o)
		if err != nil {
			return nil, err
		}
	}
	s := &selected{options: o}
	if machine, ok := ctx.Value(machineSelectionKey{}).(machineSelectionKey); ok {
		s.machinePrepared = machine.prepared
	}
	defer func() {
		if returned != nil {
			// Prefix maintenance can publish before the selected next unit has
			// an intent. Its global obligation survives a selection failure.
			prefixPending := false
			if s.home != nil && s.zcode != nil && s.binding.HomeID != "" {
				pending, prefixErr := s.assessZcodePrefixMaintenance(context.WithoutCancel(ctx))
				prefixPending = pending || prefixErr != nil
				returned = errors.Join(returned, prefixErr)
			}
			if s.zcode != nil && s.zcode.transfer != nil {
				pending := s.zcodeTransferPersisted()
				facts := s.observeZcodeTransferCommit(Result{})
				closeErr := s.closeZcodeResources()
				if pending || facts.OperationCommitted || prefixPending {
					returned = &zcodeTransferSelectionError{errors.Join(returned, closeErr), facts}
				} else {
					returned = errors.Join(returned, closeErr)
				}
			} else {
				if _, machine := ctx.Value(machineSelectionKey{}).(machineSelectionKey); machine && o.Tool == "agents" {
					returned = errors.Join(returned, s.closeMachineSelection())
				} else {
					s.close()
				}
				if prefixPending {
					returned = &zcodeTransferSelectionError{returned, Result{}}
				}
			}
		}
	}()
	// Verify before preparing any installation container. Only the read-only
	// removal observer may render the layout from the retained Skills receipt.
	var initial installownership.Report
	if o.observeRetiredRuntime {
		if !readonly || !recoveryObservation || o.MachineUpgrade != nil {
			return nil, ErrConflict
		}
	} else {
		initial, err = installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
		if err != nil {
			return nil, err
		}
		if !initial.RuntimeResourcesVerified || initial.Identity == nil || !initial.Identity.CurrentPlatform {
			_ = initial.Close()
			return nil, ErrConflict
		}
	}
	if err := AssessUnownedCodexProjectOff(ctx, o); err != nil {
		_ = initial.Close()
		return nil, err
	}
	if claudeGlobal(o.Tool, o.Scope) {
		s.claude, err = selectClaudePolicy(ctx, o)
		if err != nil {
			_ = initial.Close()
			return nil, err
		}
	}
	if codexGlobal(o.Tool, o.Scope) || codexProject(o) {
		s.codex, err = selectCodexPolicy(ctx, o)
		if err != nil {
			_ = initial.Close()
			return nil, err
		}
		if _, machine := ctx.Value(machineSelectionKey{}).(machineSelectionKey); machine && s.codex.mode != "skills-only" &&
			(!codexGlobal(o.Tool, o.Scope) || codexProject(o)) && !machineCodexProjectRoute(o) {
			_ = initial.Close()
			return nil, ErrUnsupported
		}
	}
	if zcodeGlobal(o.Tool, o.Scope) {
		s.zcode, err = selectZcodePolicy(ctx, o)
		if err != nil {
			_ = initial.Close()
			return nil, err
		}
	}
	if initial.Identity != nil {
		initialVersion := initial.Identity.Version
		initialManifest, initialSource := initial.Identity.ManifestSHA256, initial.Identity.SourceSHA256
		s.executionIdentity = sourceIdentity{Version: initialVersion, ManifestSHA256: initialManifest, SourceSHA256: initialSource}
		for _, r := range initial.Resources {
			if r.Role == "native-executable" || strings.HasSuffix(r.Path, "/bin/tenetora") {
				if r.SHA256 != "" {
					s.executionIdentity.BinarySHA256 = r.SHA256
					break
				}
			}
		}
	}
	if candidate := o.MachineUpgrade; candidate != nil {
		if err := candidate.Check(ctx); err != nil {
			_ = initial.Close()
			return nil, err
		}
		s.executionIdentity = candidate.identity
	}
	if readonly {
		s.source = initial
	} else {
		_ = initial.Close()
	}
	prepareNewZcodeTarget := false
	if !readonly && o.Action == "update" && zcodeGlobal(o.Tool, o.Scope) && s.machinePrepared == nil {
		if _, e := os.Lstat(o.TargetRoot); errors.Is(e, os.ErrNotExist) {
			prepareNewZcodeTarget, err = s.zcodeCanPrepareMissingTarget(ctx)
			if err != nil {
				return nil, err
			}
		} else if e != nil {
			return nil, e
		}
	}
	// Prefixes are containers only; they are never recursively owned or removed.
	ancestor := parent
	for {
		info, e := os.Lstat(ancestor)
		if e == nil {
			if !info.IsDir() {
				return nil, ErrConflict
			}
			break
		}
		if !os.IsNotExist(e) {
			return nil, e
		}
		next := filepath.Dir(ancestor)
		if next == ancestor {
			return nil, ErrConflict
		}
		ancestor = next
	}
	if o.Action == "update" && !prepareNewZcodeTarget || readonly {
		if ancestor != parent {
			if readonly {
				if recoveryObservation {
					return nil, s.assessmentTargetMissing(ctx, os.ErrNotExist)
				}
				return nil, os.ErrNotExist
			}
			return nil, ErrConflict
		}
	} else {
		if err := machinePreparationCheck(ctx); err != nil {
			return nil, err
		}
		preparer, err := safeio.Open(ancestor)
		if err != nil {
			return nil, err
		}
		relative, _ := filepath.Rel(ancestor, parent)
		if relative != "." {
			err = preparer.EnsureDirectory(ctx, filepath.ToSlash(relative))
		}
		_ = preparer.Close()
		if err != nil {
			return nil, err
		}
	}
	s.target, err = safeio.Open(parent)
	if err != nil {
		return nil, err
	}
	if s.target.Path() != parent {
		return nil, ErrConflict
	}
	targetName := filepath.Base(o.TargetRoot)
	if zcodeGlobal(o.Tool, o.Scope) || dshUnitScope(o.Tool, o.Scope) || codexProject(o) {
		relative, err := filepath.Rel(parent, o.TargetRoot)
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil, ErrConflict
		}
		targetName = filepath.ToSlash(relative)
	}
	if !readonly {
		if err := machinePreparationCheck(ctx); err != nil {
			return nil, err
		}
	}
	if (o.Action == "install" || prepareNewZcodeTarget) && !readonly {
		mode, err := s.target.EntryKind(targetName)
		if errors.Is(err, os.ErrNotExist) {
			if err := s.target.EnsureDirectory(ctx, targetName); err != nil {
				return nil, err
			}
		} else if err != nil || !mode.IsDir() {
			return nil, ErrConflict
		}
	} else {
		mode, err := s.target.EntryKind(targetName)
		if err != nil || !mode.IsDir() {
			if readonly && err != nil {
				if recoveryObservation && recoveryInputMissing(err) {
					return nil, s.assessmentTargetMissing(ctx, err)
				}
				return nil, err
			}
			return nil, ErrConflict
		}
	}
	s.targetRoot, err = s.target.SelectMetadata(ctx, targetName, safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	facts, err := s.targetRoot.Facts()
	if err != nil {
		return nil, err
	}
	if !readonly {
		if err := machinePreparationBind(ctx, s, targetName); err != nil {
			return nil, err
		}
	}
	parentMeta, err := s.target.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	parentFacts, err := parentMeta.Facts()
	_ = parentMeta.Close()
	if err != nil {
		return nil, err
	}
	s.binding = binding{HomeSHA256: digest([]byte(homes.RuntimeHome)), StoreSHA256: s.target.Fingerprint(), StoreID: parentFacts.NativeID, Target: targetName, TargetID: facts.NativeID, ProjectSHA256: digest([]byte(o.Root)), Tool: o.Tool, Scope: o.Scope}
	if o.Scope == "global" && (o.codexOldProfile == nil || o.codexOldProfile.Binding.ProjectSHA256 == "") {
		s.binding.ProjectSHA256 = ""
	}
	// Tool/scope/home are in the unit identity; the target lock intentionally
	// is not, so different homes/scopes cannot concurrently write one target.
	s.home, err = safeio.Open(homes.RuntimeHome)
	if err != nil {
		return nil, err
	}
	s.homeRoot, err = s.home.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	homeFacts, err := s.homeRoot.Facts()
	if err != nil {
		return nil, err
	}
	s.binding.HomeID = homeFacts.NativeID
	// The canonical unit locator must include the actual selected runtime root,
	// not merely the path text. Build it only after retaining that root.
	s.binding.UnitID = ""
	s.binding.UnitID = digest(encode(s.binding))
	if candidate, _ := ctx.Value(zcodeCandidateKey{}).(*zcodeCandidate); candidate != nil {
		b := s.binding
		b.UnitID = candidate.Binding.UnitID
		if !zcodeGlobal(o.Tool, o.Scope) || b != candidate.Binding {
			return nil, ErrConflict
		}
		s.binding = b
		base := b
		base.UnitID = ""
		if b.UnitID != digest(encode(base)) {
			s.zcode.generation = b.UnitID
		}
	}
	s.setUnitBinding(s.binding)
	if codexProject(o) {
		projectStore, e := safeio.Open(codexDescriptorRoot(o))
		if e != nil {
			return nil, e
		}
		s.codexProject = &codexProjectInput{projectStore: projectStore}
		projectRoot, e := projectStore.SelectMetadata(ctx, ".", safeio.MetadataObserve)
		if e != nil {
			return nil, e
		}
		s.codexProject.projectRoot = projectRoot
		id, e := s.codexProjectRootID(ctx)
		if e != nil {
			return nil, e
		}
		s.codexProject.spec = codexProjectSpec{Path: s.codexProjectPath(), ProjectID: id, ProjectRoot: codexDescriptorRoot(o)}
		if o.codexProjectLayout != nil {
			if o.codexProjectLayout.Binding != s.binding {
				return nil, ErrConflict
			}
			s.codexProject.spec.LegacySkillBase = o.codexProjectLayout.SkillBase
		}
	}
	if err := s.discoverCodexProfileAdoption(ctx); err != nil {
		return nil, err
	}
	if err := s.seedCodexProfileProjects(ctx); err != nil {
		return nil, err
	}
	if err := s.discoverZcodeTransfer(ctx, readonly); err != nil {
		return nil, err
	}
	if _, machine := ctx.Value(machineSelectionKey{}).(machineSelectionKey); machine && s.zcode != nil {
		if s.zcode.transfer != nil {
			return nil, ErrZCodeStandaloneTransfer
		}
	}
	if o.observeRetiredRuntime {
		current, err := readWire(ctx, s.home, s.currentPath)
		if err != nil {
			return nil, err
		}
		defer current.close()
		var observed receipt
		if !current.present || strictjson.Decode(current.raw, &observed) != nil ||
			!s.validBinding(observed.Binding) || !validSource(observed.Source) {
			return nil, ErrConflict
		}
		// Use retained metadata to reconstruct the read-only shape. Receipts
		// and retirement records still have to pass their own proof checks.
		s.executionIdentity = observed.Source
	}
	s.resources, err = s.resourcesFromSource(ctx, targetName, s.executionIdentity.Version, s.executionIdentity.ManifestSHA256, s.executionIdentity.SourceSHA256)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		if err := s.windowsResolvedShape(); err != nil {
			return nil, err
		}
	}
	if err := s.rejectCodexOldWriter(ctx); err != nil {
		return nil, err
	}
	if !recoveryObservation {
		if err := s.checkSourcePeers(ctx); err != nil {
			return nil, err
		}
	}
	if readonly {
		return s, nil
	}
	primaryExists, err := s.selectedPrimaryPresent()
	if err != nil {
		return nil, err
	}
	_, controllerErr := s.home.EntryKind(s.operationPath)
	controllerExists := controllerErr == nil || errors.Is(controllerErr, safeio.ErrFixedPending)
	if controllerErr != nil && !controllerExists && !errors.Is(controllerErr, os.ErrNotExist) {
		return nil, controllerErr
	}
	transferring := s.zcode != nil && s.zcode.transfer != nil
	existing := o.Action == "update" && !transferring && s.codexAdoption == nil && (s.zcode == nil || s.zcode.profilePeer == nil) || primaryExists || controllerExists
	var controller *controllerSelection
	if existing {
		controller, err = s.selectController(ctx)
		if err != nil {
			return nil, err
		}
		defer controller.close()
	}
	if runtimeAdapter(o.Tool) {
		if err := s.home.EnsureDirectory(ctx, "state/go-v1"); err != nil {
			return nil, err
		}
		if s.machinePrepared != nil {
			err = s.machinePrepared.HoldRuntimeOwner(ctx, o.Homes.RuntimeHome, o.Tool)
		} else {
			s.unlockRuntime, err = s.home.Lock(ctx, "state/go-v1/runtime-owner-"+o.Tool+".lock")
		}
		if err != nil {
			return nil, err
		}
		if err := checkpoint(ctx, s.options, "runtime-owner-locked"); err != nil {
			return nil, err
		}
		if err := s.checkRuntimeOwner(ctx); err != nil {
			return nil, err
		}
	}
	if err := checkpoint(ctx, s.options, "before-target-lock"); err != nil {
		return nil, err
	}
	if err := machinePreparationBind(ctx, s, targetName); err != nil {
		return nil, err
	}
	if s.codexProject != nil {
		err = s.lockCodexProjectTargets(ctx, existing)
	} else if transferring {
		err = s.lockZcodeTransferTargets(ctx)
	} else if existing {
		s.unlockTarget, err = s.target.LockExisting(ctx, path.Join(targetName, ".tenetora-install.lock"))
	} else {
		s.unlockTarget, err = s.target.Lock(ctx, path.Join(targetName, ".tenetora-install.lock"))
	}
	if err != nil {
		return nil, err
	}
	if err := s.rejectCodexOldWriter(ctx); err != nil {
		return nil, err
	}
	if err := s.validateZcodeTransferRoute(ctx); err != nil {
		return nil, err
	}
	if transferring {
		err = s.lockZcodeTransferUnits(ctx)
	} else if s.codexAdoption != nil {
		err = s.lockCodexAdoptionUnits(ctx, existing)
	} else if !existing {
		if err := machinePreparationCheck(ctx); err != nil {
			return nil, err
		}
		if err := s.home.EnsureDirectory(ctx, s.unitDir+"/transactions"); err != nil {
			return nil, err
		}
		s.unlockHome, err = s.home.Lock(ctx, s.unitDir+"/.lock")
	} else {
		s.unlockHome, err = s.home.LockExisting(ctx, s.unitDir+"/.lock")
	}
	if err != nil {
		return nil, err
	}
	if _, machine := ctx.Value(machineSelectionKey{}).(machineSelectionKey); machine {
		if err := checkpoint(ctx, s.options, "machine-unit-private-prepared"); err != nil {
			return nil, err
		}
	}
	if controller != nil {
		if err := controller.check(ctx, s); err != nil {
			return nil, err
		}
	}
	if err := s.checkCodexProfileAdoption(ctx); err != nil {
		return nil, err
	}
	if err := s.checkCodexProjectLegacy(ctx); err != nil {
		return nil, err
	}
	if err := s.checkSourcePeers(ctx); err != nil {
		return nil, err
	}
	if err := s.recoverController(ctx); err != nil {
		return nil, err
	}
	if o.Action == "update" && !transferring && s.codexAdoption == nil && (s.zcode == nil || s.zcode.profilePeer == nil) {
		if err := s.requireExistingUnit(ctx); err != nil {
			return nil, err
		}
	}
	if err := s.checkSourceUniverse(ctx); err != nil {
		return nil, err
	}
	s.source, err = installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
	if err != nil {
		return nil, err
	}
	if !s.source.RuntimeResourcesVerified || s.source.Identity == nil || !s.source.Identity.CurrentPlatform || !s.source.SnapshotAvailable {
		return nil, ErrConflict
	}
	desired := s.sourceIdentity()
	s.resources, err = s.resourcesFromSource(ctx, targetName, desired.Version, desired.ManifestSHA256, desired.SourceSHA256)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		if err := s.windowsResolvedShape(); err != nil {
			return nil, err
		}
	}
	if err := s.prepareZcodeTransfer(ctx); err != nil {
		return nil, err
	}
	// A prior controller can still inspect its home after a failed upgrade.
	// The metadata leaf belongs to installs performed by the active runtime.
	if s.dsh != nil && o.MachineUpgrade == nil {
		if err := s.ensureDSHLocator(ctx); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func lifecycleResources(targetName, version string) ([]resource, error) {
	resources := []resource{}
	for _, name := range tenetora.LifecycleSkills() {
		body, err := tenetora.LifecycleInstruction(name)
		if err != nil {
			return nil, err
		}
		for file, raw := range map[string][]byte{"SKILL.md": body, "VERSION": []byte(version + "\n")} {
			resources = append(resources, resource{Path: path.Join(targetName, name, file), SHA256: digest(raw), Mode: 0600, Content: raw})
		}
	}
	slices.SortFunc(resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return resources, nil
}

func (s *selected) requireExistingUnit(ctx context.Context) error {
	op, err := s.readOperationReadonly(ctx)
	if err != nil {
		return err
	}
	if op == nil {
		return ErrConflict
	}
	defer func() { op.wire.close() }()
	view, err := s.selectRecovery(ctx, op)
	if err != nil {
		return err
	}
	defer view.close()
	if view.current.Revision == 0 {
		return ErrConflict
	}
	return view.check(ctx, s)
}
func inside(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

func (s *selected) check(ctx context.Context, source bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Container timestamps change during our own resource publication. Pinned
	// open roots and recorded native IDs still fence replacement/redirects.
	return s.checkRoots(ctx, source)
}
func (s *selected) checkRoots(ctx context.Context, source bool) error {
	if err := checkMachineAuxiliary(ctx, s.options.machineAuxiliary, s.options.machineAuxPrepared, nil); err != nil {
		return err
	}
	if s.machinePrepared != nil {
		if err := s.machinePrepared.Check(ctx); err != nil {
			return err
		}
	}
	if err := s.checkCodexProjectRoots(ctx); err != nil {
		return err
	}
	for _, value := range []struct {
		store    *safeio.Store
		path     string
		nativeID string
	}{{s.target, s.target.Path(), s.binding.StoreID}, {s.home, s.home.Path(), s.binding.HomeID}} {
		canonical, err := installregistry.NormalizePath(value.path, "")
		if err != nil || canonical != value.path {
			return safeio.ErrChanged
		}
		if runtime.GOOS == "windows" {
			if err := checkWindowsStoreRoot(ctx, value.store, value.nativeID); err != nil {
				return err
			}
			continue
		}
		info, err := os.Lstat(value.path)
		opened, e := value.store.RootInfo()
		if err != nil || e != nil || !os.SameFile(info, opened) {
			return safeio.ErrChanged
		}
	}
	directory, err := s.target.OpenDirectory(s.binding.Target)
	if err != nil {
		return err
	}
	id, err := safeio.DirectoryIdentity(directory)
	_ = directory.Close()
	if err != nil || id != s.binding.TargetID {
		return safeio.ErrChanged
	}
	if source {
		if candidate := s.options.MachineUpgrade; candidate != nil {
			if err := candidate.Check(ctx); err != nil {
				return err
			}
		}
		if err := s.validateDSHPolicy(ctx); err != nil {
			return err
		}
		if s.options.MachineSourceCheck != nil {
			return s.options.MachineSourceCheck(ctx)
		}
		report, err := installownership.Revalidate(ctx, installownership.Options{Home: s.options.Homes.RuntimeHome}, s.source.Snapshot)
		if err != nil {
			return err
		}
		_ = report.Close()
	}
	return nil
}

func (s *selected) sourceIdentity() sourceIdentity {
	if candidate := s.options.MachineUpgrade; candidate != nil {
		return candidate.identity
	}
	i := s.source.Identity
	return sourceIdentity{Version: i.Version, ManifestSHA256: i.ManifestSHA256, SourceSHA256: i.SourceSHA256, BinarySHA256: s.sourceBinary()}
}
func (s *selected) sourceBinary() string {
	for _, r := range s.source.Resources {
		if r.Role == "native-executable" || strings.HasSuffix(r.Path, "/bin/tenetora") {
			if r.SHA256 != "" {
				return r.SHA256
			}
		}
	}
	return ""
}

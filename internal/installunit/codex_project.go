package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Project fallback is one explicitly selected unit, including its profile
// skills and the current project's hook document. It grants no host trust.
type codexProjectSpec struct {
	ProjectRoot     string `json:"project_root,omitempty"`
	LegacySkillBase string `json:"legacy_skill_base,omitempty"`
	Mode            string `json:"mode"`
	Path            string `json:"path"`
	ProjectID       string `json:"project_id"`
	Fingerprint     string `json:"managed_fingerprint"`
}
type codexProjectIntent struct {
	Others        []*codexProjectIntent              `json:"other_projects,omitempty"`
	Spec          codexProjectSpec                   `json:"spec"`
	Before        *safeio.PublicationProof           `json:"before,omitempty"`
	Owned         *codexintegration.ProjectOwnership `json:"owned,omitempty"`
	PreviousOwned *codexintegration.ProjectOwnership `json:"previous_owned,omitempty"`
	ForeignSHA256 string                             `json:"foreign_sha256"`
}
type codexProjectConfig struct {
	missingParent string
	store         *safeio.Store
	root          *safeio.MetadataVersion
	name          string
	version       *safeio.InputVersion
}

type codexProjectInput struct {
	others                      []*codexOtherProject
	previousSpec                *codexProjectSpec
	projectStore                *safeio.Store
	projectRoot                 *safeio.MetadataVersion
	hooksSelection              *codexintegration.ProjectDocumentInput
	preparedParentID            string
	document                    *codexDocumentInput
	spec                        codexProjectSpec
	owned, previousOwned        *codexintegration.ProjectOwnership
	configs                     []*codexProjectConfig
	verified, trusted, disabled bool
}

func codexProject(o Options) bool {
	return o.Tool == "codex" && (o.CodexHooks == "project" || o.CodexHooks == "off" && o.codexProjectMode == "off" || o.codexProjectMode == "native")
}
func (c *codexProjectInput) close() {
	if c == nil {
		return
	}
	for _, other := range c.others {
		other.close()
	}
	if c.hooksSelection != nil {
		c.hooksSelection.Close()
	}
	if c.document != nil && c.document.version != nil {
		_ = c.document.version.Close()
	}
	for _, input := range c.configs {
		if input.root != nil {
			_ = input.root.Close()
		}
		if input.version != nil {
			_ = input.version.Close()
		}
		_ = input.store.Close()
	}
	if c.projectRoot != nil {
		_ = c.projectRoot.Close()
	}
	if c.projectStore != nil {
		_ = c.projectStore.Close()
	}
}
func codexProjectProfile(o Options) (string, error) {
	p := environmentstatus.SDKEnvironmentValue(o.Environment, "CODEX_HOME")
	if p == "" {
		p = filepath.Join(o.Homes.UserHome, ".codex")
	}
	return installregistry.NormalizePath(p, o.Homes.UserHome)
}
func codexProjectStoreParent(o Options) (string, error) {
	if o.codexOldProfile != nil {
		return o.codexOldProfile.Store, nil
	}
	if codexCanonicalGlobal(o) {
		return filepath.VolumeName(o.TargetRoot) + string(filepath.Separator), nil
	}
	if o.codexProjectLayout != nil {
		return o.codexProjectLayout.Store, nil
	}
	profile, err := codexProjectProfile(o)
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(o.TargetRoot)
	for _, name := range []string{o.Root, filepath.Dir(profile)} {
		for !inside(parent, name) {
			next := filepath.Dir(parent)
			if next == parent {
				return "", ErrUnsupported
			}
			parent = next
		}
	}
	return parent, nil
}
func (s *selected) projectRelative(absolute string) string {
	rel, err := filepath.Rel(s.target.Path(), absolute)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel)
}
func (s *selected) codexProjectPath() string {
	return s.projectRelative(filepath.Join(codexDescriptorRoot(s.options), ".codex/hooks.json"))
}
func (s *selected) codexProjectDocument(name string) bool {
	return s.codexProject != nil && (name == s.codexProjectPath() || s.codexOtherDocument(name))
}
func (s *selected) codexProjectExpected(identity sourceIdentity) ([]byte, error) {
	if !validSource(identity) {
		return nil, ErrConflict
	}
	pack, err := codexintegration.ExpectedPackage(s.options.Homes.RuntimeHome, identity.Version, runtime.GOOS, identity.ManifestSHA256, identity.SourceSHA256)
	if err != nil {
		return nil, err
	}
	return codexintegration.ProjectFallback(pack)
}
func (s *selected) codexProjectResources(identity sourceIdentity) ([]resource, error) {
	var values []resource
	var err error
	if s.codexCanonicalNative() {
		spec := s.codexSpec(identity, "pending")
		values, err = s.codexResources(identity, &spec)
	} else {
		values, err = lifecycleResources(s.lifecycleBase(), identity.Version)
	}
	if err != nil {
		return nil, err
	}
	raw, err := s.codexProjectExpected(identity)
	if err != nil {
		return nil, err
	}
	if s.codexProjectOff() {
		raw = []byte("{}\n")
	}
	values = append(values, resource{Path: s.codexProjectPath(), SHA256: digest(raw), Mode: 0600, Content: raw})
	for _, other := range s.codexProject.others {
		values = append(values, resource{Path: other.spec.Path, SHA256: digest(raw), Mode: 0600, Content: bytes.Clone(raw)})
	}
	slices.SortFunc(values, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return values, nil
}
func (s *selected) codexProjectRootID(ctx context.Context) (string, error) {
	if s.codexProject == nil || s.codexProject.projectStore == nil || s.codexProject.projectRoot == nil {
		return "", ErrConflict
	}
	root := s.codexProject.projectRoot
	if err := root.CheckDirectory(ctx, s.codexProject.projectStore, "."); err != nil {
		return "", err
	}
	facts, err := root.Facts()
	if err != nil || facts.Kind != "directory" {
		return "", ErrConflict
	}
	return facts.NativeID, nil
}
func (s *selected) checkCodexProjectRoots(ctx context.Context) error {
	if s.codexProject == nil {
		return nil
	}
	for _, other := range s.codexProject.others {
		if other.root == nil || other.store == nil {
			return ErrConflict
		}
		if err := other.root.CheckDirectory(ctx, other.store, "."); err != nil {
			return err
		}
	}
	id, err := s.codexProjectRootID(ctx)
	if err != nil || id != s.codexProject.spec.ProjectID {
		return errors.Join(ErrConflict, err)
	}
	for _, input := range s.codexProject.configs {
		if input.root == nil {
			return ErrConflict
		}
		if err := input.root.CheckDirectory(ctx, input.store, "."); err != nil {
			return err
		}
		if input.version != nil {
			if err := input.version.Check(ctx, input.store, input.name); err != nil {
				return err
			}
		} else if err := s.checkCodexConfigAbsent(ctx, input); err != nil {
			return err
		}
	}
	return nil
}
func (s *selected) lockCodexProjectTargets(ctx context.Context, existing bool) error {
	type target struct {
		store           *safeio.Store
		name, absolute  string
		requireExisting bool
	}
	targets := []target{{s.target, path.Join(s.binding.Target, ".tenetora-install.lock"), filepath.Join(s.options.TargetRoot, ".tenetora-install.lock"), existing}, {s.codexProject.projectStore, ".tenetora-codex-hooks.lock", filepath.Join(codexDescriptorRoot(s.options), ".tenetora-codex-hooks.lock"), existing && (s.options.codexProjectLayout == nil || s.options.codexProjectLayout.Kind != "legacy") && (!codexCanonicalGlobal(s.options) || s.codexProject.previousSpec != nil)}}
	for _, other := range s.codexProject.others {
		targets = append(targets, target{other.store, ".tenetora-codex-hooks.lock", filepath.Join(s.codexRecordedProjectRoot(other.spec), ".tenetora-codex-hooks.lock"), true})
	}
	slices.SortFunc(targets, func(a, b target) int { return strings.Compare(a.absolute, b.absolute) })
	var releases []func() error
	for _, target := range targets {
		var release func() error
		var err error
		if target.requireExisting {
			release, err = target.store.LockExisting(ctx, target.name)
		} else {
			release, err = target.store.Lock(ctx, target.name)
		}
		if err != nil {
			for n := len(releases) - 1; n >= 0; n-- {
				_ = releases[n]()
			}
			return err
		}
		releases = append(releases, release)
	}
	s.unlockTarget = func() error {
		var err error
		for n := len(releases) - 1; n >= 0; n-- {
			err = errors.Join(err, releases[n]())
		}
		return err
	}
	return nil
}
func (s *selected) observeCodexProjectConfigs(ctx context.Context) error {
	profile, err := codexProjectProfile(s.options)
	if err != nil {
		return err
	}
	names := []string{filepath.Join(s.options.Root, ".codex/config.toml")}
	if !s.codexCanonicalNative() && !s.options.CodexHookRetirement {
		names = append([]string{filepath.Join(profile, "config.toml")}, names...)
	}
	for _, prior := range s.codexProject.configs {
		if prior.root != nil {
			_ = prior.root.Close()
		}
		if prior.version != nil {
			_ = prior.version.Close()
		}
		_ = prior.store.Close()
	}
	s.codexProject.configs = nil
	seen := map[string]bool{}
	for _, absolute := range names {
		if seen[absolute] {
			continue
		}
		seen[absolute] = true
		input, err := openCodexProjectConfig(ctx, absolute)
		if err != nil {
			return err
		}
		s.codexProject.configs = append(s.codexProject.configs, input)
		var raw []byte
		if input.missingParent == "" {
			var err error
			raw, input.version, err = input.store.SelectInput(ctx, input.name, codexintegration.MaxConfigBytes, safeio.InputAuthored)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		config, e := codexintegration.DecodeConfig(raw)
		if e != nil {
			return e
		}
		// A configured enabled native runtime needs an explicit host mode switch.
		// Unknown TOML leaves, approvals and opaque hashes stay untouched.
		if plugins, present := config["plugins"]; present {
			rows, ok := plugins.(map[string]any)
			if !ok {
				return ErrConflict
			}
			for _, id := range []string{codexintegration.PluginID, "agent-harness@agent-harness-local"} {
				if value, present := rows[id]; present {
					row, ok := value.(map[string]any)
					if !ok {
						return ErrConflict
					}
					value, present := row["enabled"]
					enabled, ok := value.(bool)
					if !present || !ok || enabled {
						return fmt.Errorf("Codex native registration must be explicitly disabled in /hooks before switching to project fallback: %w", ErrConflict)
					}
				}
			}
		}
	}
	return nil
}
func (s *selected) codexProjectInventory(ctx context.Context, final bool) error {
	return s.codexProjectInventoryAt(ctx, final, s.options.Root)
}
func (s *selected) codexProjectInventoryAt(ctx context.Context, final bool, projectRoot string) error {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if err := s.checkCodexSDK(ctx); err != nil {
		return err
	}
	profile, err := codexProjectProfile(s.options)
	if err != nil {
		return err
	}
	env := map[string]string{}
	for k, v := range s.options.Environment {
		env[k] = v
	}
	env["HOME"], env["USERPROFILE"] = s.options.Homes.UserHome, s.options.Homes.UserHome
	inventory := environmentstatus.CodexInventory(ctx, profile, environmentstatus.Options{Root: projectRoot, Homes: s.options.Homes, Tools: []string{"codex"}, Scope: s.options.Scope, Now: s.options.Now, Environment: env})
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if inventory.HookStatus != "present" {
		return fmt.Errorf("Codex hooks/list is %s; restore the CLI metadata API before enabling project fallback: %w", inventory.HookStatus, ErrConflict)
	}
	rows := []map[string]json.RawMessage{}
	for _, row := range inventory.Hooks {
		for _, key := range []string{"pluginId", "source"} {
			if raw, present := row[key]; present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				var text string
				if json.Unmarshal(raw, &text) != nil {
					return fmt.Errorf("Codex hooks/list contains an invalid source identity: %w", ErrConflict)
				}
			}
		}
		enabled, err := sdkEnabled(row)
		if err != nil {
			return err
		}
		id := sdkString(row, "pluginId")
		sourceKind := sdkString(row, "source")
		if sourceKind == "" || sourceKind == "plugin" && id == "" {
			return fmt.Errorf("Codex hooks/list source identity is absent or ambiguous: %w", ErrConflict)
		}
		if enabled && (id == codexintegration.PluginID || id == "agent-harness@agent-harness-local") {
			return fmt.Errorf("enabled Codex native hooks block project fallback; disable them in /hooks before switching: %w", ErrConflict)
		}
		if id == "" && sdkString(row, "source") == "project" {
			rows = append(rows, row)
		}
	}
	if final {
		definitions, err := codexintegration.ExpectedDefinitions(s.options.Homes.RuntimeHome, runtime.GOOS)
		if err != nil {
			return err
		}
		selected := []map[string]json.RawMessage{}
		for _, row := range rows {
			for _, d := range definitions {
				if c := sdkString(row, "command"); c == d.Command || c == d.CommandWindows {
					selected = append(selected, row)
					break
				}
			}
		}
		assessment := codexintegration.AssessInventory(selected, definitions, runtime.GOOS, "project-fallback", filepath.Join(projectRoot, ".codex/hooks.json"))
		if len(rows) == 0 {
			// The host may withhold all project configuration until its own
			// project trust review. Exact authored files are verified by the
			// transaction; absence is not six confirmed hooks or approval.
			s.codexProject.verified, s.codexProject.trusted, s.codexProject.disabled = false, false, false
			return s.checkCodexSDK(ctx)
		}
		if !assessment.Complete || !assessment.Canonical {
			return fmt.Errorf("Codex project fallback definitions did not match hooks/list (%s; project rows=%d): %w", assessment.Reason, len(rows), ErrConflict)
		}
		s.codexProject.verified, s.codexProject.trusted, s.codexProject.disabled = true, assessment.Trusted, assessment.Disabled
	}
	return s.checkCodexSDK(ctx)
}
func (s *selected) prepareCodexProject(ctx context.Context, current receipt) error {
	if s.codexProject == nil {
		return nil
	}
	if current.Codex != nil && !s.codexCanonicalNative() {
		return fmt.Errorf("canonical native ownership cannot be discarded by a project/off request; native resources preserved: %w", ErrConflict)
	}
	if err := s.validateCodexNativePrune(current); err != nil {
		return err
	}
	if current.Revision > 0 && current.CodexProject == nil && s.options.codexProjectLayout == nil && s.codexAdoption == nil {
		return fmt.Errorf("existing Codex unit mode requires explicit migration review: %w", ErrConflict)
	}
	if !s.codexProjectOff() {
		if err := s.observeCodexProjectConfigs(ctx); err != nil {
			return err
		}
		if err := s.codexProjectInventory(ctx, false); err != nil {
			return err
		}
	}
	if s.codexProjectOff() && current.CodexProject == nil {
		return ErrConflict
	}
	tracked, err := source.LifecycleTracked(ctx, codexDescriptorRoot(s.options), ".codex/hooks.json")
	if err != nil {
		return err
	}
	if tracked && !s.options.AllowTrackedCodexHooks {
		return fmt.Errorf("tracked project hooks require --allow-tracked-codex-hooks: %w", ErrConflict)
	}
	desired, err := s.codexProjectExpected(s.sourceIdentity())
	if err != nil {
		return err
	}
	var owned *codexintegration.ProjectOwnership
	var prior *codexProjectIntent
	if current.CodexProject != nil {
		prior, err = s.codexPriorProjectIntent(ctx, current)
		if err != nil {
			return err
		}
		for _, p := range codexIntentProjects(prior) {
			if s.codexRecordedProjectRoot(p.Spec) == codexDescriptorRoot(s.options) {
				owned = p.Owned
			}
		}
	}
	if err := s.observeCodexOtherProjects(ctx, current, prior); err != nil {
		return err
	}
	if old := s.codexProject.document; old != nil && old.version != nil {
		_ = old.version.Close()
	}
	d := &codexDocumentInput{name: s.codexProjectPath(), mode: 0600}
	s.codexProject.document = d
	if s.codexProject.hooksSelection != nil {
		s.codexProject.hooksSelection.Close()
	}
	observation, err := codexintegration.SelectProjectDocument(ctx, s.codexProject.projectStore, "hooks.json", maxFileBytes)
	if err != nil {
		return err
	}
	s.codexProject.hooksSelection = observation
	raw := observation.Raw
	var v *safeio.InputVersion
	if observation.State == "present" {
		actual, input, e := s.target.SelectInput(ctx, d.name, maxFileBytes, safeio.InputAuthored)
		if e != nil {
			return e
		}
		v = input
		facts, e := v.Facts()
		original, originalErr := observation.Version.Facts()
		if e != nil || originalErr != nil || facts.NativeID != original.NativeID || !bytes.Equal(actual, raw) {
			_ = v.Close()
			return ErrConflict
		}
		if e := observation.Check(ctx); e != nil {
			_ = v.Close()
			return e
		}
	}
	d.raw, d.version = raw, v
	if v != nil {
		facts, err := v.Facts()
		if err != nil {
			return err
		}
		d.mode = uint32(facts.Mode.Perm())
	}
	if s.codexProjectOff() {
		desired = nil
	}
	merged, err := codexintegration.MergeProject(raw, desired, owned)
	if err != nil {
		return err
	}
	foreign, err := codexintegration.MergeProject(raw, nil, owned)
	if err != nil {
		return err
	}
	d.merged, d.managed, d.foreign = merged.JSON, desired, digest(foreign.JSON)
	s.codexProject.previousOwned, s.codexProject.owned = owned, merged.Ownership
	s.codexProject.spec.Mode = "project-fallback"
	s.codexProject.spec.Fingerprint = merged.ManagedFingerprint
	if s.codexProjectOff() {
		s.codexProject.spec.Mode = "off"
		s.codexProject.spec.Fingerprint = digest([]byte("off"))
	}
	for n := range s.resources {
		if s.resources[n].Path == d.name {
			s.resources[n] = resource{Path: d.name, SHA256: digest(d.merged), Mode: d.mode, Content: bytes.Clone(d.merged)}
		}
	}
	return s.checkCodexProjectRoots(ctx)
}
func (s *selected) anchorCodexProject(ctx context.Context) (*codexProjectIntent, error) {
	if s.codexProject == nil {
		return nil, nil
	}
	c := s.codexProject
	d := c.document
	if d == nil || c.owned == nil && c.spec.Mode != "off" {
		return nil, ErrConflict
	}
	if err := s.checkCodexProjectRoots(ctx); err != nil {
		return nil, err
	}
	if s.codexProject.hooksSelection == nil {
		return nil, ErrConflict
	}
	if err := s.codexProject.hooksSelection.Check(ctx); err != nil {
		return nil, err
	}
	tracked, err := source.LifecycleTracked(ctx, codexDescriptorRoot(s.options), ".codex/hooks.json")
	if err != nil {
		return nil, err
	}
	if tracked && !s.options.AllowTrackedCodexHooks {
		return nil, ErrConflict
	}
	if d.version != nil {
		p, err := s.target.AnchorInput(ctx, d.name, digest(d.raw), fs.FileMode(d.mode), d.version)
		if err != nil {
			return nil, err
		}
		d.before = &p
	}
	others, err := s.anchorCodexOtherProjects(ctx)
	if err != nil {
		return nil, err
	}
	issued := &codexProjectIntent{Spec: c.spec, Before: d.before, Owned: c.owned, PreviousOwned: c.previousOwned, ForeignSHA256: d.foreign, Others: others}
	if membership := s.options.machineMembership; membership != nil {
		var before MachineBefore
		if err := membership.check(ctx); err != nil {
			return nil, err
		}
		var adoption *codexAdoptionSpec
		if s.codexAdoption != nil {
			adoption = s.codexAdoption.spec
		}
		if strictjson.DecodeBounded(membership.raw, &before, 16*maxMetadataBytes) != nil || !s.machineCodexProjectIssued(issued, before) ||
			!machineCodexAdoptionIssued(adoption, before.CodexAdoption) {
			return nil, ErrConflict
		}
		if err := s.checkMachineCodexProject(ctx, before, true); err != nil {
			return nil, err
		}
	}
	return issued, nil
}
func (s *selected) validateCodexProjectIntent(i intent) error {
	if s.codexProject == nil {
		if i.CodexProject != nil {
			return ErrConflict
		}
		return nil
	}
	if i.CodexProject == nil || i.Codex != nil && !codexCanonicalGlobal(s.options) {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, p := range codexIntentProjects(i.CodexProject) {
		if p == nil || !s.validCodexRecordedProject(p.Spec) || seen[p.Spec.Path] || !hashPattern.MatchString(p.ForeignSHA256) {
			return ErrConflict
		}
		seen[p.Spec.Path] = true
		if !codexCanonicalGlobal(s.options) && (len(i.CodexProject.Others) != 0 || p.Spec.LegacySkillBase != s.codexProject.spec.LegacySkillBase || p.Spec.Path != s.codexProjectPath() || p.Spec.ProjectID != s.codexProject.spec.ProjectID) {
			return ErrConflict
		}
		expected, err := s.codexProjectExpected(i.Source)
		if p.Spec.Mode == "off" {
			if p.Owned != nil || p.Spec.Fingerprint != digest([]byte("off")) {
				return ErrConflict
			}
		} else if p.Owned == nil || err != nil || !bytes.Equal(expected, p.Owned.ManagedJSON) || p.Spec.Fingerprint != p.Owned.ManagedFingerprint {
			return ErrConflict
		}
		if p.Before != nil && !s.validProof(*p.Before, p.Spec.Path) {
			return ErrConflict
		}
		if p.Owned != nil {
			if _, err := codexintegration.MergeProject(expected, nil, p.Owned); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *selected) codexProjectIntentForReceipt(ctx context.Context, r receipt) (*codexProjectIntent, error) {
	if r.MachineRestore != nil {
		_, prior, err := s.machineRestorePair(r.MachineRestore)
		if err != nil {
			return nil, err
		}
		var original receipt
		if !sameMachineCodexProjectSpec(prior.CodexProject, r.CodexProject) || prior.CodexProject == nil ||
			strictjson.Decode(r.MachineRestore.Before, &original) != nil {
			return nil, ErrConflict
		}
		return s.codexProjectIntentForReceipt(ctx, original)
	}
	w, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer w.close()
	i, err := s.decodeIntent(w.raw, r.TransactionID)
	if err != nil || i.CodexProject == nil || r.CodexProject == nil || i.CodexProject.Spec != *r.CodexProject || !bytes.Equal(encode(projectOtherSpecs(i.CodexProject)), encode(r.CodexProjects)) {
		return nil, ErrConflict
	}
	t, err := readWire(ctx, s.home, s.terminalPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer t.close()
	terminal, err := s.decodeTerminal(t.raw, r.TransactionID, i, digest(w.raw))
	if err != nil || terminal.Status != "committed" || terminal.ReceiptSHA256 != digest(encode(r)) {
		return nil, ErrConflict
	}
	return i.CodexProject, nil
}
func (s *selected) verifyCodexProjectProjection(ctx context.Context, r receipt) error {
	if r.CodexProject == nil {
		return nil
	}
	i, err := s.codexProjectIntentForReceipt(ctx, r)
	if err != nil {
		return err
	}
	return s.verifyCodexOtherProjectSpecs(ctx, r, i)
}
func (s *selected) validateCodexProjectBefore(ctx context.Context, i intent) error {
	for _, p := range codexIntentProjects(i.CodexProject) {
		var raw []byte
		var before *safeio.InputVersion
		if p.Before != nil {
			var err error
			raw, before, err = s.target.SelectPublicationAnchorInput(ctx, *p.Before, maxFileBytes)
			if before != nil {
				defer before.Close()
			}
			if err != nil || digest(raw) != p.Before.SHA {
				return errors.Join(ErrRecovery, err)
			}
		}
		foreign, err := codexintegration.MergeProject(raw, nil, p.PreviousOwned)
		if err != nil || digest(foreign.JSON) != p.ForeignSHA256 {
			return ErrRecovery
		}
		var desired []byte
		if p.Owned != nil {
			desired = p.Owned.ManagedJSON
		}
		merged, err := codexintegration.MergeProject(raw, desired, p.PreviousOwned)
		if err != nil {
			return err
		}
		wanted := merged.JSON
		if p != i.CodexProject {
			wanted = raw
			if !bytes.Equal(encode(p.Owned), encode(p.PreviousOwned)) {
				return ErrConflict
			}
		}
		mode := uint32(0600)
		if p.Before != nil {
			mode = p.Before.Mode
		}
		found := false
		for _, r := range i.Resources {
			if r.Path == p.Spec.Path && r.SHA256 == digest(wanted) && r.Mode == mode {
				found = true
			}
		}
		if !found {
			return ErrRecovery
		}
		if before != nil {
			if err := before.Check(ctx, s.target, p.Before.Anchor); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *selected) validateCodexProjectOperation(o *operation, i intent) error {
	if (i.CodexProject == nil) != (o.Proposal.CodexProject == nil) || i.CodexProject != nil && (i.CodexProject.Spec != *o.Proposal.CodexProject || !bytes.Equal(encode(projectOtherSpecs(i.CodexProject)), encode(o.Proposal.CodexProjects))) {
		return ErrConflict
	}
	if i.CodexProject == nil {
		return nil
	}
	previous := map[string]*codexintegration.ProjectOwnership{}
	if i.CodexAdoption != nil {
		var err error
		previous, err = s.adoptedPreviousOwned(context.Background(), i.CodexAdoption)
		if err != nil {
			return err
		}
	}
	if len(o.PreviousReceipt) > 0 {
		r, err := s.decodeReceipt(o.PreviousReceipt)
		if err != nil {
			return err
		}
		if r.CodexProject != nil {
			p, err := s.codexProjectIntentForReceipt(context.Background(), r)
			if err != nil {
				return err
			}
			for _, d := range codexIntentProjects(p) {
				previous[d.Spec.Path] = d.Owned
			}
		}
	}
	for _, p := range codexIntentProjects(i.CodexProject) {
		if !bytes.Equal(encode(previous[p.Spec.Path]), encode(p.PreviousOwned)) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) postflightCodexProject(ctx context.Context, r receipt) error {
	if r.CodexProject == nil {
		return nil
	}
	if err := s.checkCodexProjectRoots(ctx); err != nil {
		return err
	}
	if r.CodexProject.Mode == "off" {
		raw, err := s.target.ReadFile(r.CodexProject.Path, maxFileBytes)
		if err != nil {
			return err
		}
		expected, err := s.codexProjectExpected(r.Source)
		if err != nil {
			return err
		}
		if _, err := codexintegration.MergeProject(raw, expected, nil); err != nil {
			return err
		}
		s.codexProject.verified = true
		return nil
	}
	return s.codexProjectInventoryAt(ctx, true, s.codexRecordedProjectRoot(*r.CodexProject))
}
func (s *selected) codexProjectFeedback(r *Result) {
	if s.codexProject == nil || s.codexCanonicalNative() {
		return
	}
	if !r.OperationCommitted || r.Postflight != "pass" {
		r.HookMode = "project-fallback"
		if s.codexProjectOff() {
			r.HookMode = "off"
		}
		r.Capability = "PENDING_TRUST"
		r.PluginState = "not-applicable"
		r.RegistrationState = "not-applied"
		r.ActivationState = "unknown"
		r.RuntimeActivation = "not-observed"
		r.HostAssociation = "not-observed"
		r.ProjectGitExclude = "not-applied"
		r.SupportedHookCount = 0
		return
	}
	if s.codexProject.spec.Mode == "off" {
		r.HookMode = "off"
		r.Capability = "SKILLS_ONLY"
		r.PluginState = "not-applicable"
		r.RegistrationState = "project-hooks-removed"
		r.ActivationState = "disabled"
		r.RuntimeActivation = "inactive"
		r.HostAssociation = "not-observed"
		r.ProjectGitExclude = "not-applied"
		return
	}
	r.HookMode = "project-fallback"
	r.ProjectGitExclude = "not-applied"
	r.Capability = "PENDING_TRUST"
	r.PluginState, r.RegistrationState = "not-applicable", "project-configured"
	r.ActivationState, r.RuntimeActivation, r.HostAssociation = "review-required", "not-observed", "not-observed"
	r.DeclaredHookCount = 6
	if s.codexProject.verified {
		r.Capability = "ACTIVE"
		r.ActivationState, r.RuntimeActivation = "trust-required", "pending-trust"
		r.SupportedHookCount = 6
	}
	if s.codexProject.trusted {
		r.ActivationState, r.RuntimeActivation = "enabled", "active"
	}
	if s.codexProject.disabled {
		r.ActivationState, r.RuntimeActivation = "disabled", "inactive"
	}
}

// AssessCodexProjectCapability is query-only. It verifies the existing CLI's
// hooks/list contract and rejects an enabled native source; no target, lock,
// journal, hook file or approval is created by this observation.
func AssessCodexProjectCapability(ctx context.Context, o Options) (returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() { returned = errors.Join(returned, environmentstatus.SDKQueryRecovery(ctx)) }()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if !codexProject(o) {
		return ErrUnsupported
	}
	if installregistry.IsReservedProjectRoot(o.Root, o.Homes) || inside(o.Homes.RuntimeHome, o.Root) || inside(o.Homes.RegistryHome, o.Root) {
		return fmt.Errorf("Codex project fallback cannot write a reserved machine or user root: %w", ErrConflict)
	}
	input, err := selectCodexPolicy(ctx, o)
	if err != nil {
		return err
	}
	defer input.close()
	s := &selected{options: o, codex: input}
	return s.codexProjectInventory(ctx, false)
}

// CodexProjectRemovalTarget finds only a bounded routing candidate. The writer
// reconstructs its roots and authenticates the private controller, immutable
// intent, terminal, receipt and every current managed hook before removing it.
// Reading a receipt here never establishes ownership or skips a held lock.
func CodexProjectRemovalTarget(ctx context.Context, o Options) (string, bool, error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	if o.Tool != "codex" || o.CodexHooks != "off" {
		return "", false, nil
	}
	homes, err := installregistry.ResolveHomes(installregistry.Config{UserHome: o.Homes.UserHome, OSUserHome: o.Homes.OSUserHome, RuntimeHome: o.Homes.RuntimeHome, RegistryHome: o.Homes.RegistryHome})
	if err != nil {
		return "", false, err
	}
	o.Homes = homes
	root, err := installregistry.NormalizePath(o.Root, homes.UserHome)
	if err != nil {
		return "", false, err
	}
	store, err := safeio.Open(homes.RuntimeHome)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer store.Close()
	entries, err := store.ReadDirBounded(ctx, stateDirectory, maxTransactions*4)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	found := false
	for _, entry := range entries {
		if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) {
			continue
		}
		for _, leaf := range []string{"current.json", "operation.json"} {
			w, err := readWire(ctx, store, path.Join(stateDirectory, entry.Name(), leaf))
			if err != nil {
				return "", false, err
			}
			var r receipt
			if leaf == "current.json" {
				if strictjson.Decode(w.raw, &r) != nil {
					w.close()
					continue
				}
			} else {
				var op operation
				if strictjson.Decode(w.raw, &op) != nil {
					w.close()
					continue
				}
				r = op.Proposal
			}
			w.close()
			if r.Binding.Tool == "codex" && r.Binding.Scope == o.Scope && r.Binding.HomeSHA256 == digest([]byte(homes.RuntimeHome)) && r.CodexProject != nil && (r.Binding.ProjectSHA256 == digest([]byte(root)) || o.Scope == "global" && codexReceiptHasRoot(r, root)) {
				found = true
			}
		}
	}
	if !found {
		return "", false, nil
	}
	target := filepath.Join(root, ".codex")
	if o.Scope == "project" {
		for _, entry := range entries {
			if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) {
				continue
			}
			w, err := readWire(ctx, store, path.Join(stateDirectory, entry.Name(), "current.json"))
			if err != nil {
				return "", false, err
			}
			var r receipt
			_ = json.Unmarshal(w.raw, &r)
			w.close()
			if r.Binding.Tool == "codex" && r.Binding.Scope == o.Scope && r.Binding.ProjectSHA256 == digest([]byte(root)) && r.CodexProject != nil && r.CodexProject.LegacySkillBase == "skills" {
				target = filepath.Join(root, ".codex/skills")
			}
		}
	}
	if o.Scope == "global" {
		target, err = codexProjectProfile(o)
	}
	return target, true, err
}

// AssessCodexProjectMerge authenticates a settled existing unit without locks,
// directory preparation, anchors or writes. Its result is a planning fact;
// Execute repeats the complete selection and acquires the real target locks.
func AssessCodexProjectMerge(ctx context.Context, o Options) (eligible bool, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			eligible = false
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return false, err
	}
	s, err := selectUnitPhase(ctx, o, true)
	if recoveryInputMissing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer s.close()
	return s.assessCodexProjectMerge(ctx)
}

// AssessExistingCodexProjectFallback observes a previously owned fallback
// when native marketplace metadata is unavailable. Disabled and adopted
// layouts do not grant permission to create any new project Hooks.
func AssessExistingCodexProjectFallback(ctx context.Context, o Options) (eligible bool, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			eligible = false
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return false, err
	}
	o.CodexHooks = "project"
	s, err := selectUnitPhase(ctx, o, true)
	if recoveryInputMissing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer s.close()
	if !s.machineCodexProject() {
		return false, nil
	}
	eligible, err = s.assessCodexProjectMerge(ctx)
	if err != nil || !eligible {
		return false, err
	}
	current, _, err := s.loadCurrent(ctx)
	return err == nil && current.CodexProject != nil && current.CodexProject.Mode == "project-fallback", err
}

func (s *selected) assessCodexProjectMerge(ctx context.Context) (bool, error) {
	if s.codexProject == nil {
		return false, nil
	}
	if a := s.codexAdoption; a != nil {
		// The canonical unit does not exist yet. The old settled controller
		// authenticates the selected project's ownership; matching hook text
		// alone never does. This read path must not mint adoption anchors.
		if a.pending != nil || a.receipt.CodexProject == nil || s.codexProject.previousSpec == nil {
			return false, nil
		}
		eligible, err := a.old.assessCodexProjectMerge(ctx)
		if err != nil || !eligible {
			return false, err
		}
		if err := s.checkCodexProfileAdoption(ctx); err != nil {
			return false, err
		}
		return true, s.checkRoots(ctx, true)
	}
	op, err := s.readOperationReadonly(ctx)
	if err != nil || op == nil {
		return false, err
	}
	defer op.wire.close()
	controller, err := s.selectController(ctx)
	if err != nil {
		return false, err
	}
	defer controller.close()
	view, err := s.selectRecovery(ctx, op)
	if err != nil {
		return false, err
	}
	defer view.close()
	if view.current.Codex != nil && !s.codexCanonicalNative() {
		return false, ErrConflict
	}
	if view.pending || !view.terminalPresent || view.terminal.Status != "committed" || view.current.CodexProject == nil {
		return false, nil
	}
	if err := s.verifyReceipt(ctx, view.current); err != nil {
		return false, err
	}
	if err := view.check(ctx, s); err != nil {
		return false, err
	}
	if err := controller.check(ctx, s); err != nil {
		return false, err
	}
	return true, s.checkRoots(ctx, true)
}

// AssessUnownedCodexProjectOff refuses look-alike project commands without a
// native private unit. Neither matching text nor --force can authorize their
// removal, and an off result must not leave such hooks silently enabled.
func AssessUnownedCodexProjectOff(ctx context.Context, o Options) error {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if o.Tool != "codex" || o.CodexHooks != "off" || o.codexOldProfile != nil || o.CodexProjectCompanion {
		return nil
	}
	_, found, err := CodexProjectRemovalTarget(ctx, o)
	if err != nil || found {
		return err
	}
	store, err := safeio.Open(o.Root)
	if err != nil {
		return err
	}
	defer store.Close()
	raw, v, err := store.SelectInput(ctx, ".codex/hooks.json", maxFileBytes, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer v.Close()
	payload, err := codexintegration.Materialize(ctx, o.Homes.RuntimeHome)
	if err != nil {
		return err
	}
	desired, err := codexintegration.ProjectFallback(payload)
	if err != nil {
		return err
	}
	if _, err := codexintegration.MergeProject(raw, desired, nil); err != nil {
		return fmt.Errorf("Codex project hooks require authenticated native ownership before off; user hooks preserved: %w", ErrConflict)
	}
	return v.Check(ctx, store, ".codex/hooks.json")
}

func codexReceiptHasRoot(r receipt, root string) bool {
	if r.CodexProject != nil && r.CodexProject.ProjectRoot == root {
		return true
	}
	for _, p := range r.CodexProjects {
		if p.ProjectRoot == root {
			return true
		}
	}
	return false
}

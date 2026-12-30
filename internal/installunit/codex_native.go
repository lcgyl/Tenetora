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
	"sort"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/codexassessment"
	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type codexSpec struct {
	SourceRoot string `json:"source_root"`
	CacheRoot  string `json:"cache_root"`
	SDKVersion string `json:"sdk_version"`
}

type codexDocumentInput struct {
	name                 string
	raw, merged, managed []byte
	foreign              string
	mode                 uint32
	version              *safeio.InputVersion
	before               *safeio.PublicationProof
	legacy               *codexassessment.RegistrationProjection
	official             *codexintegration.OfficialMarketplaceRepair
	officialSnapshots    map[string]*safeio.InputVersion
}

type codexDocumentIntent struct {
	Path          string                                      `json:"path"`
	Before        *safeio.PublicationProof                    `json:"before,omitempty"`
	ManagedJSON   []byte                                      `json:"managed_json"`
	ForeignSHA256 string                                      `json:"foreign_sha256"`
	Legacy        *codexassessment.RegistrationProjection     `json:"legacy_repair,omitempty"`
	Official      *codexintegration.OfficialMarketplaceRepair `json:"official_marketplace_repair,omitempty"`
}
type codexIntent struct {
	Spec     codexSpec           `json:"spec"`
	Document codexDocumentIntent `json:"document"`
}

func (c *codexInput) close() {
	if c == nil {
		return
	}
	if c.document != nil {
		c.document.close()
	}
	if c.stage != nil {
		c.stage.close()
	}
	if c.sdkInput != nil {
		_ = c.sdkInput.Close()
	}
	if c.sdkStore != nil {
		_ = c.sdkStore.Close()
	}
}

func (d *codexDocumentInput) close() {
	if d.version != nil {
		_ = d.version.Close()
	}
	for _, input := range d.officialSnapshots {
		_ = input.Close()
	}
}

func (s *selected) codexDocument(name string) bool {
	return codexGlobal(s.options.Tool, s.options.Scope) && name == path.Join(s.binding.Target, "config.toml")
}
func (s *selected) codexActualPath(relative string) string {
	return filepath.Join(s.target.Path(), filepath.FromSlash(relative))
}
func (s *selected) codexSpec(source sourceIdentity, sdkVersion string) codexSpec {
	return codexSpec{SourceRoot: s.codexSourceRootFor(source), CacheRoot: path.Join(s.binding.Target, "plugins/cache", codexintegration.MarketplaceID, "tenetora", source.Version), SDKVersion: sdkVersion}
}
func (s *selected) validCodexSpec(spec *codexSpec, source sourceIdentity) bool {
	return spec != nil && spec.SourceRoot == s.codexSourceRootFor(source) && spec.CacheRoot == s.codexSpec(source, spec.SDKVersion).CacheRoot && spec.SDKVersion != "" && len(spec.SDKVersion) < 128
}
func (s *selected) codexResources(source sourceIdentity, spec *codexSpec) ([]resource, error) {
	if spec == nil {
		return lifecycleResources(path.Join(s.binding.Target, "skills"), source.Version)
	}
	payload, err := s.codexExpectedPackage(source)
	if err != nil {
		return nil, err
	}
	values, err := codexPackageResources(spec.SourceRoot, payload)
	if err != nil {
		return nil, err
	}
	cache, err := codexPackageResources(spec.CacheRoot, payload)
	if err != nil {
		return nil, err
	}
	values = append(values, cache...)
	raw := []byte("\n")
	values = append(values, resource{Path: path.Join(s.binding.Target, "config.toml"), SHA256: digest(raw), Mode: 0600, Content: raw})
	sort.Slice(values, func(i, j int) bool { return values[i].Path < values[j].Path })
	return values, nil
}
func (s *selected) codexResourceSet(headers []resource, source sourceIdentity, spec *codexSpec) bool {
	if spec != nil && !s.validCodexSpec(spec, source) {
		return false
	}
	expected, err := s.codexResources(source, spec)
	if err != nil || len(expected) != len(headers) {
		return false
	}
	for i, r := range headers {
		if r.Path != expected[i].Path || !hashPattern.MatchString(r.SHA256) || !s.resourceMode(r.Path, r.Mode) {
			return false
		}
	}
	return true
}
func (s *selected) codexKnownPath(name string) bool {
	if s.codexDocument(name) {
		return true
	}
	relative := strings.TrimPrefix(name, s.binding.Target+"/")
	if relative == name {
		return false
	}
	parts := strings.Split(relative, "/")
	var leaf string
	switch {
	case len(parts) >= 2 && parts[0] == "skills":
		return s.codexLoosePath(name)
	case len(parts) >= 5 && parts[0] == ".tenetora-go" && parts[1] == s.binding.UnitID && parts[2] == "sources" && hashPattern.MatchString(parts[3]):
		leaf = strings.Join(parts[4:], "/")
		if codexCanonicalGlobal(s.options) && parts[4] == "native" {
			leaf = strings.Join(parts[5:], "/")
		}
	case len(parts) >= 6 && strings.Join(parts[:4], "/") == "plugins/cache/tenetora-local/tenetora":
		if parts[4] == "" || strings.Contains(parts[4], "..") || strings.ContainsAny(parts[4], "\\:\x00\r\n") {
			return false
		}
		leaf = strings.Join(parts[5:], "/")
	default:
		return false
	}
	payload, err := codexintegration.ExpectedPackage(s.options.Homes.RuntimeHome, "0.0.0", runtime.GOOS, strings.Repeat("0", 64), strings.Repeat("0", 64))
	if err != nil {
		return false
	}
	_, found := payload.Files[leaf]
	return found
}
func (s *selected) codexLoosePath(name string) bool {
	for _, skill := range tenetora.LifecycleSkills() {
		for _, leaf := range []string{"SKILL.md", "VERSION"} {
			if name == path.Join(s.binding.Target, "skills", skill, leaf) {
				return true
			}
		}
	}
	return false
}

func (s *selected) validateCodexIntent(i intent) error {
	if err := s.validateCodexProjectIntent(i); err != nil {
		return err
	}
	if s.codexProject != nil && i.Codex == nil {
		return nil
	}
	if codexGlobal(s.options.Tool, s.options.Scope) && i.Lifecycle != nil && i.Codex == nil {
		if !s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle) {
			return ErrConflict
		}
		return nil
	}
	if !codexGlobal(s.options.Tool, s.options.Scope) {
		if i.Codex != nil {
			return ErrConflict
		}
		return nil
	}
	var spec *codexSpec
	if i.Codex != nil {
		spec = &i.Codex.Spec
	}
	validResources := s.codexResourceSet(i.Resources, i.Source, spec)
	if i.CodexProject != nil && codexCanonicalGlobal(s.options) {
		validResources = s.codexNativeProjectResourceSet(i.Resources, i.Source, spec, &i.CodexProject.Spec, projectOtherSpecs(i.CodexProject))
	}
	if !validResources {
		return ErrConflict
	}
	if i.Codex == nil {
		return nil
	}
	d := i.Codex.Document
	wanted, err := codexintegration.NativeConfigForSource(s.codexActualPath(i.Codex.Spec.SourceRoot))
	if err != nil || d.Path != path.Join(s.binding.Target, "config.toml") || !hashPattern.MatchString(d.ForeignSHA256) || !bytes.Equal(d.ManagedJSON, wanted) {
		return ErrConflict
	}
	if d.Before != nil && !s.validProof(*d.Before, d.Path) {
		return ErrConflict
	}
	if d.Legacy != nil && (d.Before == nil || d.Legacy.ConfigSHA256 != d.Before.SHA) {
		return ErrConflict
	}
	if d.Official != nil && (d.Before == nil || !hashPattern.MatchString(d.Official.ConfigSHA256) ||
		d.Legacy == nil && d.Official.ConfigSHA256 != d.Before.SHA || len(d.Official.IDs) == 0 || len(d.Official.IDs) > 2) {
		return ErrConflict
	}
	return nil
}

func (s *selected) codexIntentForReceipt(ctx context.Context, r receipt) (*codexIntent, error) {
	if r.MachineRestore != nil {
		_, prior, err := s.machineRestorePair(r.MachineRestore)
		if err != nil {
			return nil, err
		}
		var original receipt
		if !sameMachineCodexSpec(prior.Codex, r.Codex) || prior.Codex == nil ||
			strictjson.Decode(r.MachineRestore.Before, &original) != nil {
			return nil, ErrConflict
		}
		return s.codexIntentForReceipt(ctx, original)
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || i.Codex == nil || i.Source != r.Source {
		return nil, ErrConflict
	}
	tw, err := readWire(ctx, s.home, s.terminalPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer tw.close()
	terminal, err := s.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
	if err != nil || terminal.Status != "committed" || terminal.ReceiptSHA256 != digest(encode(r)) {
		return nil, ErrConflict
	}
	return i.Codex, nil
}

func (s *selected) verifyCodexProjection(ctx context.Context, r receipt) error {
	if r.Codex == nil {
		return nil
	}
	i, err := s.codexIntentForReceipt(ctx, r)
	if err != nil {
		return err
	}
	d := i.Document
	raw, version, err := s.target.SelectInput(ctx, d.Path, codexintegration.MaxConfigBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer version.Close()
	managed, _, err := codexintegration.SplitNativeConfig(raw)
	if err != nil || !bytes.Equal(managed, d.ManagedJSON) {
		return errors.Join(ErrConflict, err)
	}
	return version.Check(ctx, s.target, d.Path)
}

func (s *selected) observeCodex(ctx context.Context, current receipt) error {
	if s.codex == nil || s.codex.mode != "native" || s.codex.spec == nil {
		return ErrConflict
	}
	if old := s.codex.document; old != nil {
		old.close()
	}
	d := &codexDocumentInput{name: path.Join(s.binding.Target, "config.toml"), mode: 0600, managed: bytes.Clone(s.codex.wanted)}
	s.codex.document = d
	raw, version, err := s.target.SelectInput(ctx, d.name, codexintegration.MaxConfigBytes, safeio.InputAuthored)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if version != nil {
		d.raw, d.version = raw, version
		facts, err := version.Facts()
		if err != nil {
			return err
		}
		d.mode = uint32(facts.Mode.Perm())
	}
	mergeInput := d.raw
	if s.options.CodexLegacyRepair {
		if s.options.machineMembership == nil || d.version == nil {
			return ErrConflict
		}
		assessment, err := codexassessment.Assess(ctx, codexassessment.Options{
			UserHome: s.options.Homes.OSUserHome, CodexHome: s.options.TargetRoot, TenetoraHome: s.options.Homes.RuntimeHome,
		})
		if err != nil || !assessment.Recoverable() {
			return errors.Join(ErrConflict, err)
		}
		d.legacy = &codexassessment.RegistrationProjection{ConfigSHA256: assessment.ConfigSHA256, SectionKeys: assessment.SectionKeys}
		mergeInput, err = d.legacy.Apply(d.raw)
		if err != nil {
			return err
		}
	}
	d.official, err = codexintegration.PlanOfficialMarketplaceRepair(mergeInput, s.options.TargetRoot)
	if err != nil {
		return err
	}
	if d.official != nil {
		d.officialSnapshots = make(map[string]*safeio.InputVersion, len(d.official.IDs))
		for _, id := range d.official.IDs {
			name := path.Join(s.binding.Target, codexintegration.OfficialMarketplaceSnapshot(id))
			snapshot, input, err := s.target.SelectInput(ctx, name, codexintegration.OfficialSnapshotLimit, safeio.InputAuthored)
			if err != nil {
				return errors.Join(codexintegration.ErrOfficialMarketplace, err)
			}
			d.officialSnapshots[name] = input
			if err := codexintegration.ValidateOfficialMarketplaceSnapshot(id, snapshot); err != nil {
				return err
			}
		}
		mergeInput, err = d.official.Apply(mergeInput, s.options.TargetRoot)
		if err != nil {
			return err
		}
	}
	managed, foreign, err := codexintegration.SplitNativeConfig(mergeInput)
	if err != nil {
		return err
	}
	d.foreign = foreign
	if current.Codex == nil {
		var projection struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if json.Unmarshal(managed, &projection) != nil || len(projection.Data) != 0 {
			return errors.New("existing Codex product registration is foreign; all user resources preserved")
		}
	}
	d.merged, err = codexintegration.MergeNativeConfig(mergeInput, d.managed)
	if err != nil {
		return err
	}
	for n := range s.resources {
		if s.resources[n].Path == d.name {
			s.resources[n].Content, s.resources[n].SHA256, s.resources[n].Mode = bytes.Clone(d.merged), digest(d.merged), d.mode
		}
	}
	return nil
}

func (s *selected) checkCodexOfficialSnapshots(ctx context.Context) error {
	if s.codex == nil || s.codex.document == nil {
		return nil
	}
	for name, input := range s.codex.document.officialSnapshots {
		if err := input.Check(ctx, s.target, name); err != nil {
			return errors.Join(codexintegration.ErrOfficialMarketplace, err)
		}
	}
	return nil
}

func (s *selected) anchorCodex(ctx context.Context) (*codexIntent, error) {
	if s.codex == nil || s.codex.mode != "native" {
		return nil, nil
	}
	d := s.codex.document
	if s.codex.spec == nil || d == nil || len(d.managed) == 0 {
		return nil, ErrConflict
	}
	if err := s.checkCodexOfficialSnapshots(ctx); err != nil {
		return nil, err
	}
	if d.version != nil {
		proof, err := s.target.AnchorInput(ctx, d.name, digest(d.raw), fs.FileMode(d.mode), d.version)
		if err != nil {
			return nil, err
		}
		d.before = &proof
	}
	result := &codexIntent{Spec: *s.codex.spec, Document: codexDocumentIntent{
		Path: d.name, Before: d.before, ManagedJSON: bytes.Clone(d.managed), ForeignSHA256: d.foreign, Legacy: d.legacy, Official: d.official,
	}}
	if membership := s.options.machineMembership; membership != nil {
		if err := membership.check(ctx); err != nil {
			return nil, err
		}
		var before MachineBefore
		if strictjson.DecodeBounded(membership.raw, &before, 16*maxMetadataBytes) != nil || !s.machineCodexIssued(result, before) {
			return nil, ErrConflict
		}
	}
	return result, nil
}

func (s *selected) validateCodexBefore(ctx context.Context, i intent) error {
	if i.Codex == nil {
		return nil
	}
	d := i.Codex.Document
	var raw []byte
	var before *safeio.InputVersion
	if d.Before != nil {
		var err error
		raw, before, err = s.target.SelectPublicationAnchorInput(ctx, *d.Before, codexintegration.MaxConfigBytes)
		if before != nil {
			defer before.Close()
		}
		if err != nil || digest(raw) != d.Before.SHA {
			return errors.Join(ErrRecovery, err)
		}
	}
	if d.Legacy != nil {
		var err error
		raw, err = d.Legacy.Apply(raw)
		if err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	if d.Official != nil {
		var err error
		raw, err = d.Official.Apply(raw, s.options.TargetRoot)
		if err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	_, foreign, err := codexintegration.SplitNativeConfig(raw)
	if err != nil || foreign != d.ForeignSHA256 {
		return ErrRecovery
	}
	merged, err := codexintegration.MergeNativeConfig(raw, d.ManagedJSON)
	if err != nil {
		return err
	}
	mode := uint32(0600)
	if d.Before != nil {
		mode = d.Before.Mode
	}
	for _, resource := range i.Resources {
		if resource.Path == d.Path && resource.SHA256 == digest(merged) && resource.Mode == mode {
			if before != nil {
				return before.Check(ctx, s.target, d.Before.Anchor)
			}
			return nil
		}
	}
	return ErrRecovery
}

func (s *selected) prepareCodexNative(ctx context.Context, current receipt) error {
	if s.codex == nil || s.codex.mode != "native" {
		return nil
	}
	if err := s.verifyCodexMaterializer(ctx); err != nil {
		return err
	}
	payload, err := s.codexExpectedPackage(s.sourceIdentity())
	if err != nil {
		return err
	}
	reuse := current.Codex != nil && !s.options.Force && current.Codex.SourceRoot == s.codexSourceRootFor(s.sourceIdentity()) && current.Codex.CacheRoot == s.codexSpec(s.sourceIdentity(), current.Codex.SDKVersion).CacheRoot
	if reuse {
		expected, err := s.codexResources(s.sourceIdentity(), current.Codex)
		if err != nil {
			return err
		}
		for _, resource := range expected {
			if s.codexDocument(resource.Path) {
				continue
			}
			found := false
			for _, p := range current.Resources {
				found = found || p.Path == resource.Path && p.SHA == resource.SHA256 && p.Mode == resource.Mode
			}
			reuse = reuse && found
		}
	}
	if reuse {
		prior, err := s.codexIntentForReceipt(ctx, current)
		if err != nil {
			return err
		}
		spec := prior.Spec
		s.codex.spec, s.codex.wanted = &spec, bytes.Clone(prior.Document.ManagedJSON)
	} else {
		stage, err := s.stageCodexSDK(ctx, payload)
		if err != nil {
			var cleanup *codexSDKCleanupFailure
			if errors.As(err, &cleanup) {
				return err
			}
			var command *codexSDKCommandFailure
			var metadata *codexSDKMetadataFailure
			accepted := s.options.AllowSkillsOnly || s.options.CodexHooks == "auto" || s.options.CodexHooks == ""
			if s.options.machineMembership == nil && !s.codexCanonicalNative() && !s.options.RequireFull && accepted && current.Codex == nil && (errors.As(err, &metadata) || errors.As(err, &command) && command.clean) {
				if fence := s.checkRoots(ctx, true); fence != nil {
					return fence
				}
				if fence := s.checkCodexSDK(ctx); fence != nil {
					return fence
				}
				s.codex.mode, s.codex.reason = "skills-only", "sdk-api-unavailable"
				if fence := s.checkCodexNativePeers(ctx); fence != nil {
					return fence
				}
				s.resources, err = lifecycleResources(path.Join(s.binding.Target, "skills"), s.sourceIdentity().Version)
				if err == nil && runtime.GOOS == "windows" {
					s.resources, err = s.applyLifecycleModes(ctx, s.resources, s.sourceIdentity())
				}
				return err
			}
			return err
		}
		s.codex.stage = stage
		spec := s.codexSpec(s.sourceIdentity(), stage.version)
		s.codex.spec = &spec
		s.codex.wanted, err = codexintegration.NativeConfigForSource(s.codexActualPath(spec.SourceRoot))
		if err != nil {
			return err
		}
	}
	projectResources := s.codexPreparedProjectResources()
	s.resources, err = s.codexResources(s.sourceIdentity(), s.codex.spec)
	s.resources = append(s.resources, projectResources...)
	sort.Slice(s.resources, func(i, j int) bool { return s.resources[i].Path < s.resources[j].Path })
	if err != nil {
		return err
	}
	if current.Codex == nil {
		if err := s.requireMarketplaceNativeSourceBefore(ctx, current, s.sourceIdentity(), s.codex.spec.SourceRoot, s.resources); err != nil {
			return err
		}
		if err := s.requireEmptyCodexNativeTree(ctx, path.Join(s.binding.Target, "plugins/cache", codexintegration.MarketplaceID, "tenetora")); err != nil {
			return err
		}
	} else {
		for _, root := range []string{s.codex.spec.SourceRoot, s.codex.spec.CacheRoot} {
			if root != current.Codex.SourceRoot && root != current.Codex.CacheRoot {
				if err := s.requireEmptyCodexNativeTree(ctx, root); err != nil {
					return err
				}
			}
		}
	}
	return s.observeCodex(ctx, current)
}

func sdkEnabled(row map[string]json.RawMessage) (bool, error) {
	raw, present := row["enabled"]
	if !present {
		return true, nil
	}
	var enabled bool
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &enabled) != nil {
		return false, ErrConflict
	}
	return enabled, nil
}

func (s *selected) postflightCodex(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.Codex == nil {
		return nil
	}
	if err := s.checkCodexOfficialSnapshots(ctx); err != nil {
		return err
	}
	if err := s.checkCodexSDK(ctx); err != nil {
		return err
	}
	if err := s.verifyCodexInventory(ctx, r, extras); err != nil {
		return err
	}
	environment := map[string]string{}
	for key, value := range s.options.Environment {
		environment[key] = value
	}
	environment["HOME"], environment["USERPROFILE"], environment["CODEX_HOME"] = s.options.Homes.UserHome, s.options.Homes.UserHome, s.options.TargetRoot
	inventory := environmentstatus.CodexInventory(ctx, s.options.TargetRoot, environmentstatus.Options{Root: s.options.Root, Homes: s.options.Homes, Tools: []string{"codex"}, Scope: "global", Now: s.options.Now, Environment: environment})
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if inventory.PluginStatus != "present" || inventory.HookStatus != "present" {
		return fmt.Errorf("Codex native SDK postflight inventory is unavailable (plugins=%s, hooks=%s)", inventory.PluginStatus, inventory.HookStatus)
	}
	selected := 0
	for _, row := range inventory.PluginEntries {
		if sdkString(row, "pluginId") != codexintegration.PluginID {
			continue
		}
		selected++
		var installed bool
		enabled, err := sdkEnabled(row)
		var pluginSource, marketSource map[string]json.RawMessage
		if err != nil || !enabled || json.Unmarshal(row["installed"], &installed) != nil || !installed || sdkString(row, "name") != "tenetora" || sdkString(row, "marketplaceName") != codexintegration.MarketplaceID || sdkString(row, "version") != r.Source.Version || json.Unmarshal(row["source"], &pluginSource) != nil || json.Unmarshal(row["marketplaceSource"], &marketSource) != nil || sdkString(pluginSource, "source") != "local" || sdkString(pluginSource, "path") != s.codexActualPath(r.Codex.SourceRoot) || sdkString(marketSource, "sourceType") != "local" || sdkString(marketSource, "source") != s.codexActualPath(r.Codex.SourceRoot) {
			return errors.New("Codex SDK did not confirm the exact enabled native registration")
		}
		if raw, present := row["scope"]; present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			if scope := sdkString(row, "scope"); scope != "global" && scope != "user" {
				return ErrConflict
			}
		}
		if raw, present := row["installedPath"]; present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && sdkString(row, "installedPath") != s.codexActualPath(r.Codex.CacheRoot) {
			return ErrConflict
		}
	}
	if selected != 1 {
		return errors.New("Codex native registration is absent or ambiguous")
	}
	expected, err := codexintegration.ExpectedDefinitions(s.options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil {
		return err
	}
	selectedHooks := []map[string]json.RawMessage{}
	for _, row := range inventory.Hooks {
		id := sdkString(row, "pluginId")
		if raw, present := row["pluginId"]; present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			var value string
			if json.Unmarshal(raw, &value) != nil {
				return ErrConflict
			}
		}
		if id == codexintegration.PluginID {
			selectedHooks = append(selectedHooks, row)
			continue
		}
		enabled, err := sdkEnabled(row)
		if err != nil {
			return err
		}
		if enabled && id == "agent-harness@agent-harness-local" {
			return errors.New("Codex still enables the legacy native runtime; user resources preserved")
		}
		if id == "" && sdkString(row, "source") == "project" {
			command := sdkString(row, "command")
			for _, definition := range expected {
				if command == definition.Command || command == definition.CommandWindows {
					return errors.New("Codex project fallback conflicts with the native runtime; project resources preserved")
				}
			}
		}
	}
	assessment := codexintegration.AssessInventory(selectedHooks, expected, runtime.GOOS, "native-hooks", s.codexActualPath(path.Join(r.Codex.CacheRoot, "hooks/hooks.json")))
	if !assessment.Complete || !assessment.Canonical {
		return errors.New("Codex native hook definitions did not match the installed runtime")
	}
	if err := s.checkCodexSDK(ctx); err != nil {
		return err
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	if err := s.checkCodexOfficialSnapshots(ctx); err != nil {
		return err
	}
	s.codex.verified, s.codex.trusted, s.codex.disabled = true, assessment.Trusted, assessment.Disabled
	return nil
}

// New desired work applies its policy after observing the SDK. A retained
// transaction's authenticated commit is finalized independently of a later
// caller's stricter flags; those flags cannot rewrite the earlier decision.
func (s *selected) acceptCodexRequestedCapability() error {
	if s.codex == nil || s.codex.mode != "native" || !s.codex.disabled {
		return nil
	}
	if s.options.RequireFull || !s.options.AllowSkillsOnly && s.options.CodexHooks != "" && s.options.CodexHooks != "auto" {
		return errors.New("Codex user-disabled hooks cannot satisfy the requested full native capability")
	}
	return nil
}

func (s *selected) checkCodexAbortedTrees(ctx context.Context, o *operation, prior receipt) error {
	if o.Proposal.Codex == nil {
		return nil
	}
	for _, root := range []string{o.Proposal.Codex.SourceRoot, o.Proposal.Codex.CacheRoot} {
		if prior.Codex != nil && (root == prior.Codex.SourceRoot || root == prior.Codex.CacheRoot) {
			continue
		}
		if root == o.Proposal.Codex.SourceRoot && prior.Codex == nil {
			expected, err := s.codexResources(o.Source, o.Proposal.Codex)
			if err != nil {
				return errors.Join(ErrRecovery, err)
			}
			if err := s.requireMarketplaceNativeSourceBefore(ctx, prior, o.Source, root, expected); err != nil {
				return errors.Join(ErrRecovery, err)
			}
		} else if err := s.requireEmptyCodexNativeTree(ctx, root); err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	return nil
}

func (s *selected) verifyCodexInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if runtime.GOOS == "windows" {
		return s.verifyWindowsCodexInventory(ctx, r, extras)
	}
	if r.Codex == nil {
		return nil
	}
	for _, relative := range []string{r.Codex.SourceRoot, r.Codex.CacheRoot} {
		root, err := s.target.SelectMetadata(ctx, relative, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		allowed := map[string]bool{}
		directories := map[string]bool{relative: true}
		proofs := append(append([]safeio.PublicationProof{}, r.Resources...), extras...)
		for _, p := range proofs {
			if !strings.HasPrefix(p.Path, relative+"/") {
				continue
			}
			for _, name := range []string{p.Path, p.Anchor, p.Temporary} {
				allowed[name] = true
				for dir := path.Dir(name); strings.HasPrefix(dir, relative+"/") || dir == relative; dir = path.Dir(dir) {
					directories[dir] = true
					if dir == relative {
						break
					}
				}
			}
		}
		count := 0
		err = filepath.WalkDir(s.codexActualPath(relative), func(absolute string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			count++
			if count > 512 {
				return ErrConflict
			}
			rel, e := filepath.Rel(s.target.Path(), absolute)
			if e != nil {
				return e
			}
			name := filepath.ToSlash(rel)
			if entry.Type()&fs.ModeSymlink != 0 {
				return ErrConflict
			}
			if entry.IsDir() {
				if !directories[name] {
					return errors.New("unknown Codex package directory is preserved")
				}
				return nil
			}
			if !entry.Type().IsRegular() || !allowed[name] {
				return errors.New("unknown Codex package/cache file is preserved")
			}
			return nil
		})
		if err == nil {
			err = root.Check(ctx, s.target, relative)
		}
		_ = root.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) retireCodexFallback(ctx context.Context, o *operation, current receipt) error {
	if !codexGlobal(s.options.Tool, s.options.Scope) || o.Proposal.Codex == nil || current.Revision == 0 || current.Codex != nil || emptyRestoredLifecycle(current) {
		return nil
	}
	proofs := []safeio.PublicationProof{}
	for _, proof := range current.Resources {
		if s.codexLoosePath(proof.Path) {
			proofs = append(proofs, proof)
		}
	}
	if len(current.Links) > 9 || len(proofs) != (9-len(current.Links))*2 {
		return ErrConflict
	}
	for _, p := range proofs {
		if !s.codexLoosePath(p.Path) || s.target.CheckPublication(ctx, p) != nil {
			return ErrConflict
		}
		o.Entries = append(o.Entries, entry{Path: p.Path, Previous: &p})
		if err := s.saveOperation(ctx, o); err != nil {
			return err
		}
		index := len(o.Entries) - 1
		if err := checkpoint(ctx, s.options, "before-retire:"+p.Path); err != nil {
			return err
		}
		if err := s.target.RemovePublishedWithProof(ctx, p, maxFileBytes, func(proof safeio.RemovalProof) error {
			o.Entries[index].Retirement = &proof
			o.removalObserved = true
			return s.saveOperation(ctx, o)
		}); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "after-retire:"+p.Path); err != nil {
			return err
		}
	}
	return nil
}

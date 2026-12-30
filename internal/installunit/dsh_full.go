package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type dshSpec struct {
	Mode    string `json:"mode"`
	Profile string `json:"profile"`
	Bundle  string `json:"bundle"`
	Patch   string `json:"patch"`
}
type dshIntent struct {
	Spec          dshSpec                  `json:"spec"`
	ManagedJSON   []byte                   `json:"managed_json,omitempty"`
	ForeignSHA256 string                   `json:"foreign_sha256,omitempty"`
	Before        *safeio.PublicationProof `json:"before,omitempty"`
}
type dshInput struct {
	profile, bundle, manifest, patch string
	profileAbs                       string
	mode                             string
	manifestRaw                      []byte
	manifestVersion                  *safeio.InputVersion
	raw, merged, managed             []byte
	foreign                          string
	modeBits                         uint32
	version                          *safeio.InputVersion
	before                           *safeio.PublicationProof
	verified                         bool
}

func (d *dshInput) close() {
	if d == nil {
		return
	}
	if d.version != nil {
		_ = d.version.Close()
	}
	if d.manifestVersion != nil {
		_ = d.manifestVersion.Close()
	}
}
func selectedDSHHome(o Options) string {
	if home := o.Environment["DSH_HOME"]; home != "" {
		return home
	}
	return filepath.Join(o.Homes.UserHome, ".dsh")
}
func selectedDSHProfile(o Options) (string, error) {
	value := o.Environment["DSH_PROFILE_DIR"]
	if value == "" {
		name := o.Environment["DSH_PROFILE"]
		if name == "" {
			name = "desktop"
		}
		if name == "." || name == ".." || strings.ContainsAny(name, "/\\:\x00\r\n") {
			return "", ErrConflict
		}
		value = filepath.Join(selectedDSHHome(o), "profiles", name)
	}
	return installregistry.NormalizePath(value, o.Homes.UserHome)
}

// DSHInstallationTarget retains the original split: one global loose skills
// surface and a separate native unit for each initialized profile.
func DSHInstallationTarget(o Options) (string, error) {
	_, target, _, err := selectDSHInstallation(o)
	return target, err
}

func selectDSHInstallation(o Options) (string, string, bool, error) {
	profile, err := selectedDSHProfile(o)
	if err != nil {
		return "", "", false, err
	}
	home, err := installregistry.NormalizePath(selectedDSHHome(o), o.Homes.UserHome)
	if err != nil {
		return "", "", false, err
	}
	fallback := filepath.Join(home, "skills")
	if o.MachineDSHLoose {
		if profile != fallback {
			return "", "", false, ErrConflict
		}
		return profile, fallback, false, nil
	}
	info, err := os.Lstat(filepath.Join(profile, "package.json"))
	if os.IsNotExist(err) {
		return profile, fallback, false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if !info.Mode().IsRegular() || profile == fallback {
		return "", "", false, ErrConflict
	}
	return profile, profile, true, nil
}
func (s *selected) initDSH(ctx context.Context) error {
	if !dshUnitScope(s.options.Tool, s.options.Scope) {
		return nil
	}
	if s.dsh != nil {
		s.dsh.close()
	}
	profile, target, native, err := selectDSHInstallation(s.options)
	if err != nil {
		return err
	}
	if target != s.options.TargetRoot {
		return safeio.ErrChanged
	}
	s.dsh = &dshInput{mode: "skills-only", profileAbs: profile, modeBits: 0600}
	d := s.dsh
	if native {
		if inside(s.options.Homes.RuntimeHome, profile) {
			return ErrConflict
		}
		d.mode = "native"
		d.profile = s.binding.Target
		d.bundle = path.Join(d.profile, "tenetora-bundles/tenetora")
		d.manifest = path.Join(d.profile, "package.json")
		d.patch = path.Join(d.profile, "cordis.patch.yml")
		d.manifestRaw, d.manifestVersion, err = s.target.SelectInput(ctx, d.manifest, dshintegration.MaxProfileBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		selection, err := dshintegration.InspectProfile(d.manifestRaw)
		if err != nil {
			return errors.Join(ErrConflict, err)
		}
		if selection.Dependency != "" || selection.BundleSelected {
			return fmt.Errorf("dsh-profile-package-managed: selected dependency/bundle requires ownership review; no second patch was mounted: %w", ErrConflict)
		}
	}
	if d.mode == "skills-only" && (s.options.RequireFull || !s.options.AllowSkillsOnly) {
		return fmt.Errorf("dsh-profile-uninitialized: accept skills-only or initialize the selected DSH profile: %w", ErrConflict)
	}
	return nil
}
func (s *selected) dshSpec() dshSpec {
	d := s.dsh
	return dshSpec{Mode: d.mode, Profile: d.profile, Bundle: d.bundle, Patch: d.patch}
}
func (s *selected) validDSHSpec(spec *dshSpec) bool {
	if s.dsh == nil || spec == nil || (spec.Mode != "native" && spec.Mode != "skills-only") {
		return false
	}
	return *spec == s.dshSpec()
}
func (s *selected) dshPatch(name string) bool { return s.dsh != nil && name == s.dsh.patch }
func (s *selected) dshDesiredProjection() ([]byte, error) {
	// AppBoot anchors this local row as a file URL. Native ESM resolution
	// requires the executable module, rather than its package directory.
	relative, err := filepath.Rel(filepath.Join(s.target.Path(), filepath.FromSlash(s.dsh.profile)), filepath.Join(s.target.Path(), filepath.FromSlash(s.dsh.bundle), "index.js"))
	if err != nil {
		return nil, err
	}
	name := filepath.ToSlash(relative)
	if !strings.HasPrefix(name, ".") {
		name = "./" + name
	}
	return dshintegration.PatchProjection(name, s.options.Homes.RuntimeHome, runtime.GOOS)
}
func (s *selected) dshResources(source sourceIdentity, spec *dshSpec) ([]resource, error) {
	if !s.validDSHSpec(spec) {
		return nil, ErrConflict
	}
	if spec.Mode == "skills-only" {
		return lifecycleResources(s.binding.Target, source.Version)
	}
	resources, err := dshNativeResources(s.options.Homes.RuntimeHome, spec.Bundle, source)
	if err != nil {
		return nil, err
	}
	resources = append(resources, resource{Path: spec.Patch, SHA256: digest(nil), Mode: 0600})
	slices.SortFunc(resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return resources, nil
}
func (s *selected) dshResourceSet(headers []resource, source sourceIdentity, spec *dshSpec) bool {
	expected, err := s.dshResources(source, spec)
	if err != nil || len(expected) != len(headers) {
		return false
	}
	for n, r := range headers {
		if r.Path != expected[n].Path || !hashPattern.MatchString(r.SHA256) || !s.resourceMode(r.Path, r.Mode) || !s.dshPatch(r.Path) && r.Mode != 0600 {
			return false
		}
	}
	return true
}
func (s *selected) dshKnownPath(name string) bool {
	if s.dsh == nil {
		return false
	}
	if s.dshPatch(name) {
		return true
	}
	spec := s.dshSpec()
	resources, err := s.dshResources(s.executionIdentity, &spec)
	if err != nil {
		return false
	}
	for _, r := range resources {
		if r.Path == name {
			return true
		}
	}
	return false
}
func (s *selected) validateDSHPolicy(ctx context.Context) error {
	if s.dsh == nil {
		return nil
	}
	if s.dsh.manifestVersion != nil {
		return s.dsh.manifestVersion.Check(ctx, s.target, s.dsh.manifest)
	}
	if s.options.MachineDSHLoose {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(s.dsh.profileAbs, "package.json")); !recoveryInputMissing(err) {
		return errors.Join(ErrConflict, err)
	}
	return nil
}
func (s *selected) checkDSHSurface(ctx context.Context) error {
	if s.dsh == nil {
		return nil
	}
	if err := s.validateDSHPolicy(ctx); err != nil {
		return err
	}
	if _, err := s.home.EntryKind(s.operationPath); err == nil || errors.Is(err, safeio.ErrFixedPending) {
		return nil
	} else if !recoveryInputMissing(err) {
		return err
	}
	if s.dsh.mode == "skills-only" {
		return nil
	}
	if _, err := s.target.EntryKind(s.dsh.bundle); !recoveryInputMissing(err) {
		return errors.Join(ErrConflict, err)
	}
	raw, version, err := s.target.SelectInput(ctx, s.dsh.patch, dshintegration.MaxPatchBytes, safeio.InputAuthored)
	if recoveryInputMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer version.Close()
	if err := s.validateDSHPatch(raw); err != nil {
		return errors.Join(ErrConflict, err)
	}
	managed, _, err := dshintegration.SplitPatch(raw)
	if err != nil || managed != nil {
		return errors.Join(ErrConflict, err)
	}
	return version.Check(ctx, s.target, s.dsh.patch)
}
func (s *selected) validateDSHIntent(i intent) error {
	if s.dsh == nil {
		if i.DSH != nil {
			return ErrConflict
		}
		return nil
	}
	if i.DSH == nil || !(i.Lifecycle != nil && i.DSH.Spec.Mode == "skills-only" && s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle)) && !s.dshResourceSet(i.Resources, i.Source, &i.DSH.Spec) {
		return ErrConflict
	}
	d := i.DSH
	if d.Spec.Mode == "skills-only" {
		if len(d.ManagedJSON) > 0 || d.Before != nil || d.ForeignSHA256 != "" {
			return ErrConflict
		}
		return nil
	}
	if dshintegration.ValidateRecordedPatchProjection(d.ManagedJSON, filepath.Join(s.target.Path(), filepath.FromSlash(d.Spec.Profile)), filepath.Join(s.target.Path(), filepath.FromSlash(d.Spec.Bundle)), s.options.Homes.RuntimeHome, runtime.GOOS) != nil || !hashPattern.MatchString(d.ForeignSHA256) {
		return ErrConflict
	}
	mode := uint32(0600)
	if d.Before != nil {
		if !s.validProof(*d.Before, d.Spec.Patch) {
			return ErrConflict
		}
		mode = d.Before.Mode
	}
	for _, r := range i.Resources {
		if s.dshPatch(r.Path) && r.Mode != mode {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) dshManagedFromReceipt(ctx context.Context, r receipt) ([]byte, error) {
	if r.MachineRestore != nil && len(r.MachineRestore.Before) > 0 {
		prior, err := s.decodeReceipt(r.MachineRestore.Before)
		if err != nil {
			return nil, err
		}
		return s.dshManagedFromReceipt(ctx, prior)
	}
	if r.DSH == nil || r.DSH.Mode == "skills-only" {
		return nil, nil
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || i.Source != r.Source || i.Revision != r.Revision || i.DSH == nil || i.DSH.Spec != *r.DSH {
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
	return bytes.Clone(i.DSH.ManagedJSON), nil
}
func (s *selected) observeDSH(ctx context.Context, current receipt) error {
	if s.dsh == nil || s.dsh.mode == "skills-only" {
		return nil
	}
	d := s.dsh
	if d.version != nil {
		_ = d.version.Close()
		d.version = nil
	}
	d.before = nil
	d.modeBits = 0600
	var err error
	d.managed, err = s.dshDesiredProjection()
	if err != nil {
		return err
	}
	d.raw, d.version, err = s.target.SelectInput(ctx, d.patch, dshintegration.MaxPatchBytes, safeio.InputAuthored)
	if err != nil && !recoveryInputMissing(err) {
		return err
	}
	if d.version != nil {
		facts, err := d.version.Facts()
		if err != nil {
			return err
		}
		d.modeBits = uint32(facts.Mode.Perm())
	}
	if err := s.validateDSHPatch(d.raw); err != nil {
		return errors.Join(ErrConflict, err)
	}
	owned, err := s.dshManagedFromReceipt(ctx, current)
	if err != nil {
		return err
	}
	d.merged, d.foreign, err = dshintegration.MergePatch(d.raw, owned, d.managed)
	if err != nil {
		return errors.Join(ErrConflict, err)
	}
	if err := s.validateDSHPatch(d.merged); err != nil {
		return errors.Join(ErrConflict, err)
	}
	for n := range s.resources {
		if s.dshPatch(s.resources[n].Path) {
			s.resources[n].Content = bytes.Clone(d.merged)
			s.resources[n].SHA256 = digest(d.merged)
			s.resources[n].Mode = d.modeBits
		}
	}
	return s.validateDSHPolicy(ctx)
}
func (s *selected) anchorDSH(ctx context.Context) (*dshIntent, error) {
	if s.dsh == nil {
		return nil, nil
	}
	d := s.dsh
	i := &dshIntent{Spec: s.dshSpec()}
	if d.mode == "skills-only" {
		return i, nil
	}
	if d.version != nil {
		proof, err := s.target.AnchorInput(ctx, d.patch, digest(d.raw), fs.FileMode(d.modeBits), d.version)
		if err != nil {
			return nil, err
		}
		d.before = &proof
	}
	i.ManagedJSON = bytes.Clone(d.managed)
	i.ForeignSHA256 = d.foreign
	i.Before = d.before
	if membership := s.options.machineMembership; membership != nil {
		var before MachineBefore
		if err := membership.check(ctx); err != nil {
			return nil, err
		}
		if strictjson.DecodeBounded(membership.raw, &before, 16*maxMetadataBytes) != nil ||
			before.DSHManifest == nil || !before.DSHPatchBefore.matches(i.Before) {
			return nil, ErrConflict
		}
		if err := before.DSHManifest.check(ctx, s.target, d.manifest, dshintegration.MaxProfileBytes); err != nil {
			return nil, err
		}
	}
	return i, nil
}
func (s *selected) validateDSHBefore(ctx context.Context, i intent, previous receipt) error {
	if i.DSH == nil || i.DSH.Spec.Mode == "skills-only" {
		return nil
	}
	var before []byte
	if p := i.DSH.Before; p != nil {
		if runtime.GOOS == "windows" {
			raw, input, err := s.target.SelectPublicationInput(ctx, *p, p.Anchor, dshintegration.MaxPatchBytes)
			if err != nil {
				return err
			}
			defer input.Close()
			if err := input.Check(ctx, s.target, p.Anchor); err != nil {
				return err
			}
			before = raw
		} else {
			if err := s.target.CheckPublicationFile(ctx, *p, p.Anchor); err != nil {
				return err
			}
			var err error
			before, err = s.target.ReadFile(p.Anchor, dshintegration.MaxPatchBytes)
			mode, modeErr := s.target.EntryKind(p.Anchor)
			if err != nil || modeErr != nil || uint32(mode.Perm()) != p.Mode || digest(before) != p.SHA {
				return ErrRecovery
			}
		}
	}
	if s.validateDSHPatch(before) != nil {
		return ErrRecovery
	}
	owned, err := s.dshManagedFromReceipt(ctx, previous)
	if err != nil {
		return err
	}
	merged, foreign, err := dshintegration.MergePatch(before, owned, i.DSH.ManagedJSON)
	if err != nil || foreign != i.DSH.ForeignSHA256 || s.validateDSHPatch(merged) != nil {
		return errors.Join(ErrRecovery, err)
	}
	for _, r := range i.Resources {
		if s.dshPatch(r.Path) && r.SHA256 != digest(merged) {
			return ErrRecovery
		}
	}
	return nil
}
func (s *selected) verifyDSHProjection(ctx context.Context, r receipt) error {
	if r.DSH == nil || r.DSH.Mode == "skills-only" {
		return nil
	}
	owned, err := s.dshManagedFromReceipt(ctx, r)
	if err != nil {
		return err
	}
	raw, version, err := s.target.SelectInput(ctx, r.DSH.Patch, dshintegration.MaxPatchBytes, safeio.InputAuthored)
	if err != nil {
		return err
	}
	defer version.Close()
	if s.validateDSHPatch(raw) != nil {
		return ErrConflict
	}
	managed, _, err := dshintegration.SplitPatch(raw)
	if err != nil || !bytes.Equal(managed, owned) {
		return ErrConflict
	}
	return version.Check(ctx, s.target, r.DSH.Patch)
}
func (s *selected) verifyDSHInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	return s.verifyDSHInventoryForSource(ctx, r, extras, s.executionIdentity)
}

// Only proofs from the authenticated operation may account for its temporary
// files while the unit still owes publication cleanup.
func dshOperationPublications(o *operation) []safeio.PublicationProof {
	if o.Proposal.DSH == nil || o.Proposal.DSH.Mode != "native" {
		return nil
	}
	var proofs []safeio.PublicationProof
	for _, e := range o.Entries {
		for _, proof := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if proof != nil {
				proofs = append(proofs, *proof)
			}
		}
	}
	return proofs
}

// The explicit current source separates this read-only inventory boundary
// from runtime activation. Production supplies its inspected execution source;
// boundary tests may supply a verified incoming bundle, never call Execute or
// claim that an unactivated runtime has obtained write authority.
func (s *selected) verifyDSHInventoryForSource(ctx context.Context, r receipt, extras []safeio.PublicationProof, current sourceIdentity) error {
	if r.DSH == nil || r.DSH.Mode == "skills-only" {
		return nil
	}
	if err := s.authenticateDSHInventory(ctx, r); err != nil {
		return err
	}
	files := map[string][]byte{}
	allowed := map[string]bool{}
	dirs := map[string]bool{}
	for _, proof := range append(append([]safeio.PublicationProof{}, r.Resources...), extras...) {
		for _, name := range []string{proof.Path, proof.Anchor, proof.Temporary} {
			if strings.HasPrefix(name, r.DSH.Bundle+"/") {
				allowed[name] = true
			}
		}
	}
	for _, proof := range r.Resources {
		if !strings.HasPrefix(proof.Path, r.DSH.Bundle+"/") {
			continue
		}
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return err
		}
		var raw []byte
		if runtime.GOOS == "windows" {
			body, input, err := s.selectWindowsPrivateProofInput(ctx, proof, proof.Path)
			if err != nil {
				return err
			}
			err = input.Check(ctx, s.target, proof.Path)
			closeErr := input.Close()
			if err := errors.Join(err, closeErr); err != nil {
				return err
			}
			raw = body
		} else {
			var err error
			raw, err = s.target.ReadFile(proof.Path, maxFileBytes)
			mode, modeErr := s.target.EntryKind(proof.Path)
			if err != nil || modeErr != nil || digest(raw) != proof.SHA || uint32(mode.Perm()) != proof.Mode {
				return errors.Join(ErrConflict, err, modeErr)
			}
		}
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return err
		}
		files[strings.TrimPrefix(proof.Path, r.DSH.Bundle+"/")] = raw
		for dir := path.Dir(proof.Path); dir != r.DSH.Bundle && dir != "."; dir = path.Dir(dir) {
			dirs[dir] = true
		}
	}
	if err := s.dshInventoryContents(r.Source, current, files); err != nil {
		return err
	}
	entries := 0
	var walk func(string) error
	walk = func(directory string) error {
		children, err := s.target.ReadDirBounded(ctx, directory, 256)
		if err != nil {
			return err
		}
		for _, child := range children {
			entries++
			if entries > 256 {
				return ErrConflict
			}
			name := path.Join(directory, child.Name())
			if child.IsDir() {
				if !dirs[name] {
					return ErrConflict
				}
				if err := walk(name); err != nil {
					return err
				}
			} else if !allowed[name] || child.Type()&fs.ModeSymlink != 0 {
				return ErrConflict
			}
		}
		return nil
	}
	return walk(r.DSH.Bundle)
}
func (s *selected) postflightDSH(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.DSH == nil {
		return ErrConflict
	}
	if err := s.validateDSHPolicy(ctx); err != nil {
		return err
	}
	if err := s.verifyDSHInventory(ctx, r, extras); err != nil {
		return err
	}
	if r.DSH.Mode == "native" {
		iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
		if err != nil {
			return err
		}
		defer iw.close()
		i, err := s.decodeIntent(iw.raw, r.TransactionID)
		if err != nil || i.DSH == nil || i.DSH.Spec != *r.DSH || i.Source != r.Source {
			return ErrConflict
		}
		raw, version, err := s.target.SelectInput(ctx, r.DSH.Patch, dshintegration.MaxPatchBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		defer version.Close()
		managed, _, err := dshintegration.SplitPatch(raw)
		if err != nil || !bytes.Equal(managed, i.DSH.ManagedJSON) || s.validateDSHPatch(raw) != nil {
			return ErrConflict
		}
		if err := version.Check(ctx, s.target, r.DSH.Patch); err != nil {
			return err
		}
	}
	s.dsh.verified = true
	return nil
}
func (s *selected) dshFeedback(result *Result) {
	if s.dsh == nil {
		return
	}
	result.RuntimeActivation, result.HostAssociation = "unknown", "not-observed"
	result.ActivationState = "unknown"
	result.Capability = "SKILLS_ONLY"
	if s.dsh.mode == "native" {
		result.Capability = "ACTIVE_PARTIAL"
		if s.dsh.verified {
			result.PluginState, result.RegistrationState = "configured-native", "profile-patch"
		}
	}
}

func dshContract() error {
	if _, _, err := tenetora.PlatformResource(); err != nil {
		return err
	}
	var doc struct {
		Platforms map[string]struct {
			Installer string `json:"installer"`
			Maximum   string `json:"maximum_capability"`
		} `json:"platforms"`
	}
	// Platform descriptors contain other fields; read only this exact selection.
	var root map[string]json.RawMessage
	if strictjson.Decode(tenetora.PlatformContractBytes(), &root) != nil {
		return ErrConflict
	}
	if json.Unmarshal(tenetora.PlatformContractBytes(), &doc) != nil || doc.Platforms["dsh"].Installer != "cordis-bundle" || doc.Platforms["dsh"].Maximum != "ACTIVE_PARTIAL" {
		return ErrUnsupported
	}
	return nil
}
func (s *selected) validateDSHMaterialized(ctx context.Context) error {
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	if err := s.checkDSHSurface(ctx); err != nil {
		return err
	}
	if s.dsh.mode == "native" {
		if candidate := s.options.MachineUpgrade; candidate != nil {
			if err := candidate.verifyWorker(ctx); err != nil {
				return err
			}
			desired := candidate.identity
			spec := s.dshSpec()
			expected, err := s.dshResources(desired, &spec)
			if err != nil || !sameResourceVersions(expected, s.resources) {
				return errors.Join(ErrConflict, err)
			}
			s.materialized = true
			return s.checkRoots(ctx, true)
		}
		pack, err := dshintegration.Materialize(ctx, s.options.Homes.RuntimeHome)
		if err != nil {
			return err
		}
		source := s.sourceIdentity()
		if pack.RuntimeHome != s.options.Homes.RuntimeHome || pack.Version != source.Version || pack.RuntimeManifestSHA256 != source.ManifestSHA256 || pack.RuntimeSourceSHA256 != source.SourceSHA256 || len(pack.Files) != 35 {
			return ErrConflict
		}
	}
	s.materialized = true
	return s.checkRoots(ctx, true)
}

func (s *selected) validateDSHPatch(raw []byte) error {
	return dshintegration.ValidatePatchSelection(raw, filepath.Join(s.target.Path(), filepath.FromSlash(s.dsh.profile)), filepath.Join(s.target.Path(), filepath.FromSlash(s.dsh.bundle)))
}

// An authenticated historical intent records exact emitted hashes. Current
// templates cannot reconstruct those bytes after a release changes JS/skills.
// They are exact only for the current inspected source; every historical file
// still needs its recorded native identity, mode and hash above.
func (s *selected) dshInventoryContents(recorded, current sourceIdentity, files map[string][]byte) error {
	if !validSource(recorded) || !validSource(current) || len(files) != 35 {
		return ErrConflict
	}
	if recorded == current {
		return dshintegration.ValidateResources(s.options.Homes.RuntimeHome, recorded.Version, runtime.GOOS, recorded.ManifestSHA256, recorded.SourceSHA256, files)
	}
	var fields map[string]json.RawMessage
	if strictjson.Decode(files["package.json"], &fields) != nil || fields == nil {
		return ErrConflict
	}
	text := func(raw json.RawMessage, want string) bool {
		var got string
		return strictjson.Decode(raw, &got) == nil && got == want
	}
	if !text(fields["name"], dshintegration.PackageName) || !text(fields["version"], recorded.Version) {
		return ErrConflict
	}
	var metadata map[string]json.RawMessage
	if strictjson.Decode(fields["tenetora"], &metadata) != nil || metadata == nil {
		return ErrConflict
	}
	for key, want := range map[string]string{"format": dshintegration.Format, "runtime_home": s.options.Homes.RuntimeHome, "os": runtime.GOOS, "manifest_sha256": recorded.ManifestSHA256, "source_sha256": recorded.SourceSHA256} {
		if !text(metadata[key], want) {
			return ErrConflict
		}
	}
	return nil
}

// Inventory bytes are admitted only by the sealed intent plus either its
// committed terminal or the selected applying operation. The latter covers
// receipt finalization/recovery before a terminal exists; it grants no new
// source execution or publication authority.
func (s *selected) authenticateDSHInventory(ctx context.Context, r receipt) error {
	if r.DSH == nil || r.DSH.Mode != "native" {
		return ErrConflict
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || i.Source != r.Source || i.Revision != r.Revision || i.Binding != r.Binding || i.DSH == nil || i.DSH.Spec != *r.DSH || len(i.Resources) != len(r.Resources) {
		return ErrConflict
	}
	proofs := map[string]safeio.PublicationProof{}
	for _, proof := range r.Resources {
		if _, seen := proofs[proof.Path]; seen || !s.validProof(proof, proof.Path) {
			return ErrConflict
		}
		proofs[proof.Path] = proof
	}
	for _, header := range i.Resources {
		proof, present := proofs[header.Path]
		if !present || proof.SHA != header.SHA256 || proof.Mode != header.Mode {
			return ErrConflict
		}
	}
	tw, err := readWire(ctx, s.home, s.terminalPath(r.TransactionID))
	if err != nil {
		return err
	}
	defer tw.close()
	if tw.present {
		terminal, err := s.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
		if err != nil || terminal.Status != "committed" || terminal.ReceiptSHA256 != digest(encode(r)) {
			return ErrConflict
		}
		if err := tw.version.Check(ctx, s.home, s.terminalPath(r.TransactionID)); err != nil {
			return err
		}
	} else {
		operation, err := s.readOperationReadonly(ctx)
		if err != nil {
			return err
		}
		if operation == nil {
			return ErrConflict
		}
		defer operation.wire.close()
		if (operation.Status != "applying" && operation.Status != "recovery-required") || operation.ID != r.TransactionID || operation.Source != r.Source || operation.Revision != r.Revision || operation.Binding != r.Binding || operation.IntentSHA256 != digest(iw.raw) || operation.Proposal.DSH == nil || *operation.Proposal.DSH != *r.DSH || len(operation.Proposal.Resources) != len(proofs) {
			return ErrConflict
		}
		if err := s.operationIntent(operation, i); err != nil {
			return err
		}
		for _, proof := range operation.Proposal.Resources {
			if proofs[proof.Path] != proof {
				return ErrConflict
			}
		}
		if err := operation.wire.version.Check(ctx, s.home, s.operationPath); err != nil {
			return err
		}
	}
	return iw.version.Check(ctx, s.home, s.intentPath(r.TransactionID))
}

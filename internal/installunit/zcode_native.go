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

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

type zcodeSpec struct {
	CacheRoot string `json:"cache_root"`
}
type zcodeDocumentInput struct {
	kind, name           string
	raw, merged, managed []byte
	foreign              string
	mode                 uint32
	version              *safeio.InputVersion
	before               *safeio.PublicationProof
}
type zcodeDocumentIntent struct {
	Kind          string                   `json:"kind"`
	Path          string                   `json:"path"`
	Before        *safeio.PublicationProof `json:"before,omitempty"`
	ManagedJSON   []byte                   `json:"managed_json"`
	ForeignSHA256 string                   `json:"foreign_sha256"`
}
type zcodeIntent struct {
	Spec         zcodeSpec             `json:"spec"`
	Documents    []zcodeDocumentIntent `json:"documents"`
	MissingCache bool                  `json:"missing_cache,omitempty"`
}

func zcodeIntentSpec(i *zcodeIntent) *zcodeSpec {
	if i == nil {
		return nil
	}
	return &i.Spec
}

func zcodeSDKEnabled(row map[string]json.RawMessage) (bool, error) {
	raw, present := row["enabled"]
	var enabled bool
	if !present || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &enabled) != nil {
		return false, ErrConflict
	}
	return enabled, nil
}

// An arbitrary selected cache can sort after the SDK registry. Publish the
// complete package before making it discoverable; canonical intent/receipt
// ordering remains unchanged. Other hosts retain their original iteration.
func (s *selected) publicationResources() []resource {
	if s.codexProject != nil && len(s.codexProject.others) > 0 {
		out := []resource{}
		for _, r := range s.resources {
			if !s.codexReadonlyProject(r.Path) {
				out = append(out, r)
			}
		}
		return out
	}
	if s.dsh != nil && s.dsh.mode == "native" {
		values := []resource{}
		for _, r := range s.resources {
			if !s.dshPatch(r.Path) {
				values = append(values, r)
			}
		}
		for _, r := range s.resources {
			if s.dshPatch(r.Path) {
				values = append(values, r)
			}
		}
		return values
	}
	if s.zcode == nil {
		return s.resources
	}
	values := make([]resource, 0, len(s.resources))
	for _, r := range s.resources {
		if !s.zcodeDocument(r.Path) {
			values = append(values, r)
		}
	}
	for _, kind := range []string{"config", "registry"} {
		name := s.zcodeDocumentNames()[kind]
		for _, r := range s.resources {
			if r.Path == name {
				values = append(values, r)
			}
		}
	}
	return values
}

func (z *zcodeInput) close() {
	if z == nil {
		return
	}
	if z.transfer != nil {
		z.transfer.close()
	}
	if z.profilePeer != nil {
		z.profilePeer.close()
	}
	for _, d := range z.documents {
		if d.version != nil {
			_ = d.version.Close()
		}
	}
	if z.sdkInput != nil {
		_ = z.sdkInput.Close()
	}
	if z.sdkStore != nil {
		_ = z.sdkStore.Close()
	}
}
func (s *selected) zcodeDocumentNames() map[string]string {
	config := path.Join(s.binding.Target, "cli/config.json")
	if s.zcode != nil {
		if relative, err := filepath.Rel(s.target.Path(), s.zcode.configPath); err == nil {
			config = filepath.ToSlash(relative)
		}
	}
	return map[string]string{"registry": path.Join(s.binding.Target, "cli/plugins/installed_plugins.json"), "config": config}
}
func (s *selected) zcodeDocument(name string) bool {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) {
		return false
	}
	for _, value := range s.zcodeDocumentNames() {
		if value == name {
			return true
		}
	}
	return false
}
func (s *selected) zcodeActualPath(relative string) string {
	return filepath.Join(s.target.Path(), filepath.FromSlash(relative))
}

func (s *selected) zcodeSharedProofs(proofs []safeio.PublicationProof) []safeio.PublicationProof {
	var shared []safeio.PublicationProof
	for _, proof := range proofs {
		if s.zcodeDocument(proof.Path) {
			shared = append(shared, proof)
		}
	}
	return shared
}
func (s *selected) zcodeSpec(source sourceIdentity) (zcodeSpec, error) {
	if s.zcode == nil {
		return zcodeSpec{}, ErrConflict
	}
	base, err := filepath.Rel(s.target.Path(), s.zcode.packageBase())
	if err != nil {
		return zcodeSpec{}, err
	}
	return zcodeSpec{CacheRoot: path.Join(filepath.ToSlash(base), "tenetora-local/tenetora", source.Version)}, nil
}

// zcodeRecordView resolves a cache named by an already selected unit's
// metadata. It is used to decode and verify history. The live selector and
// writer keep their independently selected cache policy.
func (s *selected) zcodeRecordView(b binding, source sourceIdentity, spec *zcodeSpec) *selected {
	if s.zcode == nil || spec == nil || b != s.binding || !validSource(source) || s.validZcodeSpec(spec, source) {
		return s
	}
	prior := receipt{Binding: b, Source: source, ZCode: spec}
	cache, err := transferCache(s.target.Path(), prior)
	if err != nil || cache == s.target.Path() || !inside(s.target.Path(), cache) ||
		inside(cache, s.options.Homes.RuntimeHome) || inside(s.options.Homes.RuntimeHome, cache) ||
		inside(cache, s.options.Homes.RegistryHome) || inside(s.options.Homes.RegistryHome, cache) {
		return s
	}
	view := *s
	policy := *s.zcode
	policy.cacheBase = cache
	view.zcode = &policy
	return &view
}
func (s *selected) validZcodeSpec(spec *zcodeSpec, source sourceIdentity) bool {
	if spec == nil || strings.HasPrefix(spec.CacheRoot, "/") || path.Clean(spec.CacheRoot) != spec.CacheRoot {
		return false
	}
	parts := strings.Split(spec.CacheRoot, "/")
	if len(parts) < 3 || strings.Join(parts[len(parts)-3:len(parts)-1], "/") != "tenetora-local/tenetora" || parts[len(parts)-1] != source.Version || strings.ContainsAny(spec.CacheRoot, "\\:\x00\r\n") {
		return false
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	selected, err := s.zcodeSpec(source)
	return err == nil && *spec == selected
}
func (s *selected) zcodeExpectedPackage(source sourceIdentity) (zcodeintegration.Package, error) {
	if !validSource(source) || !zcodeGlobal(s.options.Tool, s.options.Scope) {
		return zcodeintegration.Package{}, ErrConflict
	}
	return zcodeintegration.ExpectedPackage(s.options.Homes.RuntimeHome, source.Version, runtime.GOOS, source.ManifestSHA256, source.SourceSHA256)
}
func (s *selected) zcodeResources(source sourceIdentity, spec *zcodeSpec) ([]resource, error) {
	if !s.validZcodeSpec(spec, source) {
		return nil, ErrConflict
	}
	pack, err := s.zcodeExpectedPackage(source)
	if err != nil || len(pack.Files) != 20 {
		return nil, errors.Join(ErrConflict, err)
	}
	values := []resource{}
	for name, raw := range pack.Files {
		values = append(values, resource{Path: path.Join(spec.CacheRoot, name), SHA256: digest(raw), Mode: 0600, Content: bytes.Clone(raw)})
	}
	for kind, name := range s.zcodeDocumentNames() {
		raw := []byte("{}\n")
		if kind == "registry" {
			raw = []byte("{\"version\":1,\"plugins\":[]}\n")
		}
		values = append(values, resource{Path: name, SHA256: digest(raw), Mode: 0600, Content: raw})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Path < values[j].Path })
	return values, nil
}
func (s *selected) zcodeResourceSet(headers []resource, source sourceIdentity, spec *zcodeSpec) bool {
	expected, err := s.zcodeResources(source, spec)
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
func (s *selected) zcodeKnownPath(name string) bool {
	if s.zcodeDocument(name) {
		return true
	}
	if strings.HasPrefix(name, "/") || path.Clean(name) != name || strings.ContainsAny(name, "\\:\x00\r\n") {
		return false
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	base, err := filepath.Rel(s.target.Path(), s.zcode.packageBase())
	if err != nil {
		return false
	}
	prefix := path.Join(filepath.ToSlash(base), "tenetora-local/tenetora")
	for i := 0; i+3 < len(parts); i++ {
		if parts[i] != "tenetora-local" || parts[i+1] != "tenetora" || parts[i+2] == "" || strings.Contains(parts[i+2], "..") {
			continue
		}
		if strings.Join(parts[:i+2], "/") != prefix {
			return false
		}
		pack, err := zcodeintegration.ExpectedPackage(s.options.Homes.RuntimeHome, "0.0.0", runtime.GOOS, strings.Repeat("0", 64), strings.Repeat("0", 64))
		if err != nil {
			return false
		}
		_, ok := pack.Files[strings.Join(parts[i+3:], "/")]
		return ok
	}
	return false
}
func (s *selected) verifyZcodeMaterializer(ctx context.Context) error {
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	if candidate := s.options.MachineUpgrade; candidate != nil {
		_, err := s.zcodeExpectedPackage(candidate.identity)
		return err
	}
	pack, err := zcodeintegration.Materialize(ctx, s.options.Homes.RuntimeHome)
	if err != nil {
		return err
	}
	source := s.sourceIdentity()
	if pack.RuntimeHome != s.options.Homes.RuntimeHome || pack.Version != source.Version || pack.RuntimeManifestSHA256 != source.ManifestSHA256 || pack.RuntimeSourceSHA256 != source.SourceSHA256 || len(pack.Files) != 20 {
		return ErrConflict
	}
	return s.checkRoots(ctx, true)
}

func (s *selected) validateZcodeIntent(i intent) error {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) {
		if i.ZCode != nil {
			return ErrConflict
		}
		return nil
	}
	if i.ZCode == nil || !s.zcodeResourceSet(i.Resources, i.Source, &i.ZCode.Spec) || len(i.ZCode.Documents) != 2 {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, d := range i.ZCode.Documents {
		if s.zcodeDocumentNames()[d.Kind] != d.Path || seen[d.Kind] || !hashPattern.MatchString(d.ForeignSHA256) {
			return ErrConflict
		}
		seen[d.Kind] = true
		if _, err := zcodeintegration.MergeMetadata(d.Kind, nil, d.ManagedJSON); err != nil {
			return err
		}
		if d.Kind == "registry" {
			if err := zcodeintegration.ValidateRegistryProjection(i.Source.Version, s.zcodeActualPath(i.ZCode.Spec.CacheRoot), d.ManagedJSON); err != nil {
				return err
			}
		} else if !bytes.Equal(d.ManagedJSON, zcodeintegration.EnabledProjection()) {
			return ErrConflict
		}
		if d.Before != nil && !s.validProof(*d.Before, d.Path) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) zcodeIntentForReceipt(ctx context.Context, r receipt) (*zcodeIntent, error) {
	if r.MachineRestore != nil {
		_, prior, err := s.machineRestorePair(r.MachineRestore)
		if err != nil {
			return nil, err
		}
		var original receipt
		if !sameMachineZcodeSpec(prior.ZCode, r.ZCode) || prior.ZCode == nil ||
			strictjson.Decode(r.MachineRestore.Before, &original) != nil {
			return nil, ErrConflict
		}
		return s.zcodeIntentForReceipt(ctx, original)
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || i.ZCode == nil || i.Source != r.Source {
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
	return i.ZCode, nil
}
func (s *selected) verifyZcodeProjection(ctx context.Context, r receipt) error {
	return s.verifyZcodeProjectionForMaintenance(ctx, r, false)
}

func (s *selected) verifyZcodeProjectionForMaintenance(ctx context.Context, r receipt, repairRegistry bool) error {
	if r.ZCode == nil {
		return nil
	}
	i, err := s.zcodeIntentForReceipt(ctx, r)
	if err != nil {
		return err
	}
	for _, d := range i.Documents {
		raw, version, err := s.target.SelectInput(ctx, d.Path, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
		if repairRegistry && d.Kind == "registry" && recoveryInputMissing(err) {
			continue
		}
		if err != nil {
			return err
		}
		managed, _, splitErr := zcodeintegration.SplitMetadata(d.Kind, raw)
		checkErr := version.Check(ctx, s.target, d.Path)
		_ = version.Close()
		match := bytes.Equal(managed, d.ManagedJSON)
		if !match && repairRegistry && d.Kind == "registry" && splitErr == nil && checkErr == nil {
			count, userOnly, err := zcodeintegration.RegistryIdentityCount(raw)
			match = err == nil && userOnly && count == 0
		}
		if splitErr != nil || checkErr != nil || !match {
			return errors.Join(ErrConflict, splitErr, checkErr)
		}
	}
	return nil
}
func (s *selected) zcodeCacheMissing(ctx context.Context, r receipt) bool {
	return s.zcode != nil && s.options.Action == "update" && s.options.Force &&
		s.validZcodeSpec(r.ZCode, r.Source) && s.requireEmptyZcodeNativeTree(ctx, r.ZCode.CacheRoot) == nil
}

func (s *selected) prepareZcodeNative(ctx context.Context, current receipt) error {
	if s.zcode == nil {
		return nil
	}
	if err := s.verifyZcodeMaterializer(ctx); err != nil {
		return err
	}
	spec, err := s.zcodeSpec(s.sourceIdentity())
	if err != nil {
		return err
	}
	s.zcode.spec = &spec
	s.zcode.missingCache = s.zcodeCacheMissing(ctx, current)
	s.resources, err = s.zcodeResources(s.sourceIdentity(), &spec)
	if err != nil {
		return err
	}
	wanted := map[string][]byte{}
	installedAt := s.options.Now.UTC().Format("2006-01-02T15:04:05.000Z")
	if s.zcode.transfer != nil && current.ZCode == nil {
		var p struct {
			Data map[string]map[string]json.RawMessage `json:"data"`
		}
		if json.Unmarshal(s.zcode.transfer.oldProjection["registry"], &p) != nil || json.Unmarshal(p.Data["user"]["installedAt"], &installedAt) != nil {
			return ErrConflict
		}
	}
	if current.ZCode != nil {
		prior, err := s.zcodeIntentForReceipt(ctx, current)
		if err != nil {
			return err
		}
		for _, d := range prior.Documents {
			if current.Source == s.sourceIdentity() && current.ZCode.CacheRoot == spec.CacheRoot && !s.options.Force {
				wanted[d.Kind] = bytes.Clone(d.ManagedJSON)
			}
			if d.Kind == "registry" {
				var projection struct {
					Data map[string]map[string]json.RawMessage `json:"data"`
				}
				if json.Unmarshal(d.ManagedJSON, &projection) == nil {
					_ = json.Unmarshal(projection.Data["user"]["installedAt"], &installedAt)
				}
			}
		}
	}
	if len(wanted) == 0 {
		wanted["registry"], err = zcodeintegration.RegistryProjection(s.sourceIdentity().Version, s.zcodeActualPath(spec.CacheRoot), installedAt, s.options.Now.UTC().Format("2006-01-02T15:04:05.000Z"))
		if err != nil {
			return err
		}
		wanted["config"] = zcodeintegration.EnabledProjection()
	}
	s.zcode.wanted = wanted
	if current.ZCode == nil || current.ZCode.CacheRoot != spec.CacheRoot {
		if err := s.requireEmptyZcodeNativeTree(ctx, spec.CacheRoot); err != nil {
			return err
		}
	}
	return s.observeZcode(ctx, current)
}

func (s *selected) observeZcode(ctx context.Context, current receipt) error {
	for _, d := range s.zcode.documents {
		if d.version != nil {
			_ = d.version.Close()
		}
	}
	s.zcode.documents = nil
	for kind, name := range s.zcodeDocumentNames() {
		d := &zcodeDocumentInput{kind: kind, name: name, mode: 0600, managed: bytes.Clone(s.zcode.wanted[kind])}
		s.zcode.documents = append(s.zcode.documents, d)
		raw, version, err := s.target.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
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
		managed, foreign, err := zcodeintegration.SplitMetadata(kind, d.raw)
		if err != nil {
			return err
		}
		d.foreign = foreign
		if kind == "registry" {
			count, userOnly, err := zcodeintegration.RegistryIdentityCount(d.raw)
			repair := s.options.Action == "update" && current.ZCode != nil && count == 0
			if err != nil || !userOnly || current.ZCode == nil && count != 0 && !(count == 1 && s.transferPeer(kind, managed)) || current.ZCode != nil && count != 1 && !repair {
				return errors.Join(ErrConflict, err)
			}
		} else {
			enabled, err := zcodeintegration.MasterEnabled(d.raw)
			if err != nil || !enabled {
				return errors.Join(ErrConflict, err)
			}
		}
		if current.ZCode == nil {
			var projection struct {
				Data map[string]json.RawMessage `json:"data"`
			}
			if json.Unmarshal(managed, &projection) != nil || len(projection.Data) != 0 && !s.transferPeer(kind, managed) {
				return ErrConflict
			}
		}
		d.merged, err = zcodeintegration.MergeMetadata(kind, d.raw, d.managed)
		if err != nil {
			return err
		}
		for i := range s.resources {
			if s.resources[i].Path == name {
				s.resources[i].Content, s.resources[i].SHA256, s.resources[i].Mode = bytes.Clone(d.merged), digest(d.merged), d.mode
			}
		}
	}
	sort.Slice(s.zcode.documents, func(i, j int) bool { return s.zcode.documents[i].name < s.zcode.documents[j].name })
	return nil
}

func (s *selected) anchorZcode(ctx context.Context) (*zcodeIntent, error) {
	if s.zcode == nil {
		return nil, nil
	}
	if s.zcode.spec == nil || len(s.zcode.documents) != 2 {
		return nil, ErrConflict
	}
	result := &zcodeIntent{Spec: *s.zcode.spec, Documents: []zcodeDocumentIntent{}, MissingCache: s.zcode.missingCache}
	for _, d := range s.zcode.documents {
		if d.version != nil {
			proof, err := s.target.AnchorInput(ctx, d.name, digest(d.raw), fs.FileMode(d.mode), d.version)
			if err != nil {
				return nil, err
			}
			d.before = &proof
		}
		result.Documents = append(result.Documents, zcodeDocumentIntent{d.kind, d.name, d.before, bytes.Clone(d.managed), d.foreign})
	}
	if membership := s.options.machineMembership; membership != nil {
		if err := membership.check(ctx); err != nil {
			return nil, err
		}
		var before MachineBefore
		if strictjson.DecodeBounded(membership.raw, &before, 16*maxMetadataBytes) != nil || !s.machineZcodeIssued(result, before) {
			return nil, ErrConflict
		}
	}
	return result, nil
}
func (s *selected) validateZcodeBefore(ctx context.Context, i intent) error {
	if i.ZCode == nil {
		return nil
	}
	for _, d := range i.ZCode.Documents {
		var raw []byte
		var input *safeio.InputVersion
		if d.Before != nil {
			var err error
			raw, input, err = s.zcodeReadCapturedDocument(ctx, *d.Before)
			if input != nil {
				defer input.Close()
			}
			if err != nil || input == nil || digest(raw) != d.Before.SHA {
				return errors.Join(ErrRecovery, err)
			}
		}
		_, foreign, err := zcodeintegration.SplitMetadata(d.Kind, raw)
		if err != nil || foreign != d.ForeignSHA256 {
			return ErrRecovery
		}
		merged, err := zcodeintegration.MergeMetadata(d.Kind, raw, d.ManagedJSON)
		if err != nil {
			return err
		}
		mode := uint32(0600)
		if d.Before != nil {
			mode = d.Before.Mode
		}
		found := false
		for _, r := range i.Resources {
			found = found || r.Path == d.Path && r.SHA256 == digest(merged) && r.Mode == mode
		}
		if !found {
			return ErrRecovery
		}
		if input != nil {
			if err := input.Check(ctx, s.target, d.Before.Anchor); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *selected) postflightZcode(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.ZCode == nil {
		return nil
	}
	if err := s.verifyZcodeInventory(ctx, r, extras); err != nil {
		return err
	}
	s.zcode.verified = true
	if err := s.checkZcodeSDK(ctx); err != nil {
		return err
	}
	environment := map[string]string{}
	for key, value := range s.options.Environment {
		environment[key] = value
	}
	environment["HOME"], environment["USERPROFILE"] = s.options.Homes.UserHome, s.options.Homes.UserHome
	environment["ZCODE_STORAGE_DIR"], environment["ZCODE_HOME"] = s.options.TargetRoot, s.options.TargetRoot
	rows, status := environmentstatus.ZCodeInventory(ctx, s.options.TargetRoot, environmentstatus.Options{Root: s.options.Root, Homes: s.options.Homes, Tools: []string{"zcode"}, Scope: "global", Now: s.options.Now, Environment: environment})
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if err := s.checkZcodeSDK(ctx); err != nil {
		return err
	}
	// Native file installation never required an online CLI. Unavailable
	// observation preserves configured-native/unknown, not loaded/approved.
	if status != "present" {
		// Ordinary unavailable SDK observation is not an install prerequisite.
		// A retained private query scene is different: it must not commit the
		// configured-native result while its writer/cleanup is unresolved.
		if status == environmentstatus.QueryRecoveryRequired {
			return fmt.Errorf("ZCode SDK query requires retained recovery: %w", ErrRecovery)
		}
		if status == "cancelled" || ctx.Err() != nil {
			return errors.Join(context.Canceled, ctx.Err())
		}
		if status == "invalid" || status == "state-unreadable" {
			return fmt.Errorf("ZCode SDK inventory is %s: %w", status, ErrConflict)
		}
		return s.checkRoots(ctx, true)
	}
	selected := []map[string]json.RawMessage{}
	for _, row := range rows {
		if sdkString(row, "id") == "agent-harness@agent-harness-local" {
			if enabled, err := zcodeSDKEnabled(row); err != nil || enabled {
				return fmt.Errorf("ZCode legacy native runtime remains active; user resources preserved: %w", ErrConflict)
			}
		}
		if sdkString(row, "id") == zcodeintegration.PluginID {
			selected = append(selected, row)
		}
	}
	if len(selected) != 1 {
		return fmt.Errorf("ZCode native registration is missing or ambiguous: %w", ErrConflict)
	}
	row := selected[0]
	root := s.zcodeActualPath(r.ZCode.CacheRoot)
	enabled, err := zcodeSDKEnabled(row)
	if err != nil || !enabled || sdkString(row, "rootPath") != root || sdkString(row, "manifestPath") != filepath.Join(root, ".zcode-plugin/plugin.json") || sdkString(row, "dataPath") != filepath.Join(s.options.TargetRoot, "cli/plugins/data", zcodeintegration.PluginID) || sdkString(row, "version") != r.Source.Version {
		return fmt.Errorf("ZCode SDK did not confirm the exact enabled native package: %w", ErrConflict)
	}
	expected, err := zcodeintegration.ExpectedDefinitions(s.options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil {
		return err
	}
	assessment := zcodeintegration.AssessInventory(row, expected, root)
	if !assessment.Canonical || !assessment.Complete && !assessment.Partial {
		return fmt.Errorf("ZCode native hook definitions mismatch (%s): %w", assessment.Reason, ErrConflict)
	}
	s.zcode.loaded, s.zcode.inventory = true, assessment
	return s.checkRoots(ctx, true)
}

func (s *selected) verifyZcodeInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if runtime.GOOS == "windows" {
		return s.verifyWindowsZcodeInventory(ctx, r, extras)
	}
	if r.ZCode == nil {
		return nil
	}
	relative := r.ZCode.CacheRoot
	root, err := s.target.SelectMetadata(ctx, relative, safeio.MetadataObserve)
	if err != nil {
		return err
	}
	defer root.Close()
	allowed := map[string]bool{}
	directories := map[string]bool{relative: true}
	for _, proof := range append(append([]safeio.PublicationProof{}, r.Resources...), extras...) {
		if !strings.HasPrefix(proof.Path, relative+"/") {
			continue
		}
		for _, name := range []string{proof.Path, proof.Anchor, proof.Temporary} {
			allowed[name] = true
			for dir := path.Dir(name); dir == relative || strings.HasPrefix(dir, relative+"/"); dir = path.Dir(dir) {
				directories[dir] = true
				if dir == relative {
					break
				}
			}
		}
	}
	count := 0
	err = filepath.WalkDir(s.zcodeActualPath(relative), func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		count++
		if count > 512 || entry.Type()&fs.ModeSymlink != 0 {
			return ErrConflict
		}
		rel, err := filepath.Rel(s.target.Path(), name)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if entry.IsDir() {
			if !directories[key] {
				return ErrConflict
			}
		} else if !entry.Type().IsRegular() || !allowed[key] {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return err
	}
	return root.Check(ctx, s.target, relative)
}

func (s *selected) checkZcodeAbortedTree(ctx context.Context, o *operation, prior receipt) error {
	if o.Proposal.ZCode == nil || prior.ZCode != nil && prior.ZCode.CacheRoot == o.Proposal.ZCode.CacheRoot {
		return nil
	}
	if err := s.requireEmptyZcodeNativeTree(ctx, o.Proposal.ZCode.CacheRoot); err != nil {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}

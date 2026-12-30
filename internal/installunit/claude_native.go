package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/claudeintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type claudeSpec struct {
	SourceRoot string `json:"source_root"`
	CacheRoot  string `json:"cache_root"`
	SDKVersion string `json:"sdk_version"`
}
type claudeDocumentIntent struct {
	Kind          string                   `json:"kind"`
	Path          string                   `json:"path"`
	Before        *safeio.PublicationProof `json:"before,omitempty"`
	ManagedJSON   []byte                   `json:"managed_json"`
	ForeignSHA256 string                   `json:"foreign_sha256"`
}
type claudeIntent struct {
	Spec      claudeSpec             `json:"spec"`
	Documents []claudeDocumentIntent `json:"documents"`
}
type claudeDocumentInput struct {
	kind, name           string
	raw, merged, managed []byte
	foreign              string
	mode                 uint32
	version              *safeio.InputVersion
	before               *safeio.PublicationProof
}

func (c *claudeInput) close() {
	if c != nil {
		for _, d := range c.documents {
			if d.version != nil {
				_ = d.version.Close()
			}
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
}
func claudeDocumentNames(target string) map[string]string {
	return map[string]string{"settings": path.Join(target, "settings.json"), "installed": path.Join(target, "plugins/installed_plugins.json"), "marketplaces": path.Join(target, "plugins/known_marketplaces.json")}
}
func (s *selected) claudeDocument(name string) bool {
	if !claudeGlobal(s.options.Tool, s.options.Scope) {
		return false
	}
	for _, value := range claudeDocumentNames(s.binding.Target) {
		if value == name {
			return true
		}
	}
	return false
}
func (s *selected) claudeSpec(source sourceIdentity, sdkVersion string) claudeSpec {
	return claudeSpec{SourceRoot: s.claudeSourceRootFor(source), CacheRoot: path.Join(s.binding.Target, "plugins/cache", claudeMetadataMarket, "tenetora", source.Version), SDKVersion: sdkVersion}
}
func (s *selected) validClaudeSpec(spec *claudeSpec, source sourceIdentity) bool {
	return spec != nil && spec.SourceRoot == s.claudeSourceRootFor(source) && spec.CacheRoot == s.claudeSpec(source, spec.SDKVersion).CacheRoot && spec.SDKVersion != "" && len(spec.SDKVersion) < 128
}
func (s *selected) claudeResources(source sourceIdentity, spec *claudeSpec) ([]resource, error) {
	if spec == nil {
		return lifecycleResources(path.Join(s.binding.Target, "skills"), source.Version)
	}
	payload, err := s.claudeExpectedPackage(source)
	if err != nil {
		return nil, err
	}
	values, err := claudePackageResources(spec.SourceRoot, payload)
	if err != nil {
		return nil, err
	}
	cache, err := claudePackageResources(spec.CacheRoot, payload)
	if err != nil {
		return nil, err
	}
	values = append(values, cache...)
	for _, name := range claudeDocumentNames(s.binding.Target) {
		raw := []byte("{}\n")
		values = append(values, resource{Path: name, SHA256: digest(raw), Mode: 0600, Content: raw})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Path < values[j].Path })
	return values, nil
}
func (s *selected) claudeResourceSet(headers []resource, source sourceIdentity, spec *claudeSpec) bool {
	if spec != nil && !s.validClaudeSpec(spec, source) {
		return false
	}
	expected, err := s.claudeResources(source, spec)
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
func (s *selected) claudeKnownPath(name string) bool {
	if s.claudeDocument(name) {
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
		leaf = strings.Join(parts, "/")
	case len(parts) >= 5 && parts[0] == ".tenetora-go" && parts[1] == s.binding.UnitID && parts[2] == "sources" && hashPattern.MatchString(parts[3]):
		leaf = strings.Join(parts[4:], "/")
	case len(parts) >= 6 && strings.Join(parts[:4], "/") == "plugins/cache/tenetora-local/tenetora":
		if len(parts[4]) == 0 || strings.Contains(parts[4], "..") || strings.ContainsAny(parts[4], "\\:\x00\r\n") {
			return false
		}
		leaf = strings.Join(parts[5:], "/")
	default:
		return false
	}
	return claudeintegration.HasPackageFile(leaf)
}
func (s *selected) validateClaudeIntent(i intent) error {
	if claudeGlobal(s.options.Tool, s.options.Scope) && i.Lifecycle != nil && i.Claude == nil {
		if !s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle) {
			return ErrConflict
		}
		return nil
	}
	if !claudeGlobal(s.options.Tool, s.options.Scope) {
		if i.Claude != nil {
			return ErrConflict
		}
		return nil
	}
	var spec *claudeSpec
	if i.Claude != nil {
		spec = &i.Claude.Spec
	}
	if !s.claudeResourceSet(i.Resources, i.Source, spec) {
		return ErrConflict
	}
	if i.Claude == nil {
		return nil
	}
	if len(i.Claude.Documents) != 3 {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, d := range i.Claude.Documents {
		if claudeDocumentNames(s.binding.Target)[d.Kind] != d.Path || seen[d.Kind] || !hashPattern.MatchString(d.ForeignSHA256) || len(d.ManagedJSON) == 0 {
			return ErrConflict
		}
		seen[d.Kind] = true
		if _, err := claudeMetadataDesired(d.Kind, d.ManagedJSON); err != nil {
			return err
		}
		if d.Before != nil && (!s.validProof(*d.Before, d.Path) || d.Before.Mode&^uint32(0777) != 0) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) claudeIntentForReceipt(ctx context.Context, r receipt) (*claudeIntent, error) {
	if r.MachineRestore != nil {
		_, prior, err := s.machineRestorePair(r.MachineRestore)
		if err != nil {
			return nil, err
		}
		var original receipt
		if !sameMachineClaudeSpec(prior.Claude, r.Claude) || prior.Claude == nil ||
			strictjson.Decode(r.MachineRestore.Before, &original) != nil {
			return nil, ErrConflict
		}
		return s.claudeIntentForReceipt(ctx, original)
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return nil, err
	}
	defer iw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil || i.Claude == nil || i.Source != r.Source {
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
	return i.Claude, nil
}
func (s *selected) verifyClaudeProjection(ctx context.Context, r receipt) error {
	if r.Claude == nil {
		return nil
	}
	i, err := s.claudeIntentForReceipt(ctx, r)
	if err != nil {
		return err
	}
	for _, d := range i.Documents {
		raw, version, err := s.target.SelectInput(ctx, d.Path, maxFileBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		managed, _, err := claudeSplitMetadata(d.Kind, raw)
		if err == nil && !bytes.Equal(managed, d.ManagedJSON) {
			err = ErrConflict
		}
		if err == nil {
			err = version.Check(ctx, s.target, d.Path)
		}
		_ = version.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *selected) observeClaude(ctx context.Context, current receipt, currentRaw []byte) error {
	if !claudeGlobal(s.options.Tool, s.options.Scope) || s.claude == nil || s.claude.mode != "native" {
		return nil
	}
	for _, d := range s.claude.documents {
		if d.version != nil {
			_ = d.version.Close()
		}
	}
	s.claude.documents = nil
	// Existing registered SDK state is not adopted just because content looks
	// canonical. Only a current authenticated native unit can supply that basis.

	if current.Claude != nil && s.claude.stage == nil {
		prior, err := s.claudeIntentForReceipt(ctx, current)
		if err != nil {
			return err
		}
		copy := prior.Spec
		s.claude.spec = &copy
		s.claude.wanted = map[string][]byte{}
		for _, d := range prior.Documents {
			s.claude.wanted[d.Kind] = append([]byte(nil), d.ManagedJSON...)
		}
	}
	if s.claude.spec == nil || len(s.claude.wanted) != 3 {
		return ErrConflict
	}
	for kind, name := range claudeDocumentNames(s.binding.Target) {
		d := &claudeDocumentInput{kind: kind, name: name, mode: 0600, managed: append([]byte(nil), s.claude.wanted[kind]...)}
		raw, version, err := s.target.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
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
		existing, foreign, err := claudeSplitMetadata(kind, d.raw)
		if err != nil {
			return err
		}
		d.foreign = foreign
		if current.Claude == nil {
			var projection claudeMetadataEnvelope
			if json.Unmarshal(existing, &projection) != nil || len(projection.Data) != 0 {
				return errors.New("existing Claude product registration is foreign; resources preserved")
			}
		}
		d.merged, err = claudeMergeMetadata(kind, d.raw, d.managed)
		if err != nil {
			return err
		}
		s.claude.documents = append(s.claude.documents, d)
	}
	sort.Slice(s.claude.documents, func(i, j int) bool { return s.claude.documents[i].name < s.claude.documents[j].name })
	for n := range s.resources {
		for _, d := range s.claude.documents {
			if s.resources[n].Path == d.name {
				s.resources[n].Content = append([]byte(nil), d.merged...)
				s.resources[n].SHA256 = digest(d.merged)
				s.resources[n].Mode = d.mode
			}
		}
	}
	return nil
}
func (s *selected) anchorClaude(ctx context.Context) (*claudeIntent, error) {
	if s.claude == nil || s.claude.mode != "native" {
		return nil, nil
	}
	if s.claude.spec == nil || len(s.claude.documents) != 3 {
		return nil, ErrConflict
	}
	result := &claudeIntent{Spec: *s.claude.spec, Documents: []claudeDocumentIntent{}}
	for _, d := range s.claude.documents {
		if d.version != nil {
			proof, err := s.target.AnchorInput(ctx, d.name, digest(d.raw), fs.FileMode(d.mode), d.version)
			if err != nil {
				return nil, err
			}
			d.before = &proof
		}
		result.Documents = append(result.Documents, claudeDocumentIntent{Kind: d.kind, Path: d.name, Before: d.before, ManagedJSON: append([]byte(nil), d.managed...), ForeignSHA256: d.foreign})
	}
	if membership := s.options.machineMembership; membership != nil {
		if err := membership.check(ctx); err != nil {
			return nil, err
		}
		var before MachineBefore
		if strictjson.DecodeBounded(membership.raw, &before, 16*maxMetadataBytes) != nil || !s.machineClaudeIssued(result, before) {
			return nil, ErrConflict
		}
	}
	return result, nil
}
func (s *selected) validateClaudeBefore(ctx context.Context, i intent) error {
	if i.Claude == nil {
		return nil
	}
	for _, d := range i.Claude.Documents {
		var raw []byte
		var before *safeio.InputVersion
		if d.Before != nil {
			var err error
			raw, before, err = s.target.SelectPublicationAnchorInput(ctx, *d.Before, maxFileBytes)
			if before != nil {
				defer before.Close()
			}
			if err != nil || digest(raw) != d.Before.SHA {
				return errors.Join(ErrRecovery, err)
			}
		}
		_, foreign, err := claudeSplitMetadata(d.Kind, raw)
		if err != nil || foreign != d.ForeignSHA256 {
			return ErrRecovery
		}
		merged, err := claudeMergeMetadata(d.Kind, raw, d.ManagedJSON)
		if err != nil {
			return err
		}
		found := false
		for _, r := range i.Resources {
			if r.Path == d.Path {
				found = r.SHA256 == digest(merged) && r.Mode == (func() uint32 {
					if d.Before != nil {
						return d.Before.Mode
					}
					return 0600
				})()
			}
		}
		if !found {
			return ErrRecovery
		}
		if before != nil {
			if err := before.Check(ctx, s.target, d.Before.Anchor); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *selected) claudeBeforeFromIntent(i intent, name string) *safeio.PublicationProof {
	if i.Claude != nil {
		for _, d := range i.Claude.Documents {
			if d.Path == name {
				return d.Before
			}
		}
	}
	return nil
}
func (s *selected) claudeCacheRelative() string {
	if s.claude == nil || s.claude.spec == nil {
		return ""
	}
	return s.claude.spec.CacheRoot
}
func (s *selected) claudeActualPath(relative string) string {
	return filepath.Join(s.target.Path(), filepath.FromSlash(relative))
}

func (s *selected) prepareClaudeNative(ctx context.Context, current receipt, currentRaw []byte) error {
	if s.claude == nil || s.claude.mode != "native" {
		return nil
	}
	payload, err := s.claudeExpectedPackage(s.sourceIdentity())
	if err != nil {
		return err
	}
	if err := s.verifyClaudeMaterializer(ctx); err != nil {
		return err
	}
	reuse := current.Claude != nil && !s.options.Force && current.Claude.SourceRoot == s.claudeSourceRootFor(s.sourceIdentity()) && current.Claude.CacheRoot == s.claudeSpec(s.sourceIdentity(), current.Claude.SDKVersion).CacheRoot
	if reuse {
		expected, err := s.claudeResources(s.sourceIdentity(), current.Claude)
		if err != nil {
			return err
		}
		for _, wanted := range expected {
			if s.claudeDocument(wanted.Path) {
				continue
			}
			found := false
			for _, known := range current.Resources {
				if known.Path == wanted.Path && known.SHA == wanted.SHA256 && known.Mode == wanted.Mode {
					found = true
				}
			}
			reuse = reuse && found
		}
	}
	if reuse {
		prior, err := s.claudeIntentForReceipt(ctx, current)
		if err != nil {
			return err
		}
		spec := prior.Spec
		s.claude.spec = &spec
		s.claude.wanted = map[string][]byte{}
		for _, d := range prior.Documents {
			s.claude.wanted[d.Kind] = append([]byte(nil), d.ManagedJSON...)
		}
	} else {
		stage, err := s.stageClaudeSDK(ctx, payload)
		if err != nil {
			var cleanup *claudeSDKCleanupFailure
			if errors.As(err, &cleanup) {
				return err
			}
			var command *claudeSDKCommandFailure
			var metadata *claudeSDKMetadataFailure
			acceptable := errors.As(err, &metadata) || (errors.As(err, &command) && command.clean)
			if acceptable && s.options.AllowSkillsOnly && !s.options.RequireFull && current.Claude == nil && s.options.machineMembership == nil {
				if checkErr := s.checkRoots(ctx, true); checkErr != nil {
					return checkErr
				}
				if checkErr := s.checkClaudeSDK(ctx); checkErr != nil {
					return checkErr
				}
				if checkErr := s.requireEmptyNativeTree(ctx, path.Join(s.binding.Target, "plugins/cache", claudeMetadataMarket, "tenetora")); checkErr != nil {
					return checkErr
				}
				s.claude.mode, s.claude.reason = "skills-only", "sdk-api-unavailable"
				s.resources, err = lifecycleResources(path.Join(s.binding.Target, "skills"), s.sourceIdentity().Version)
				if err == nil && runtime.GOOS == "windows" {
					s.resources, err = s.applyLifecycleModes(ctx, s.resources, s.sourceIdentity())
				}
				return err
			}
			return err
		}
		s.claude.stage = stage
		spec := s.claudeSpec(s.sourceIdentity(), stage.version)
		s.claude.spec = &spec
		s.claude.wanted, err = stage.managedForActual(spec, s.target.Path())
		if err != nil {
			return err
		}
	}
	resources, err := s.claudeResources(s.sourceIdentity(), s.claude.spec)
	if err != nil {
		return err
	}
	s.resources = resources
	if current.Claude == nil {
		if err := s.requireMarketplaceNativeSourceBefore(ctx, current, s.sourceIdentity(), s.claude.spec.SourceRoot, s.resources); err != nil {
			return err
		}
		if err := s.requireEmptyNativeTree(ctx, path.Join(s.binding.Target, "plugins/cache", claudeMetadataMarket, "tenetora")); err != nil {
			return err
		}
	} else if current.Claude.CacheRoot != s.claude.spec.CacheRoot {
		if err := s.requireEmptyNativeTree(ctx, s.claude.spec.CacheRoot); err != nil {
			return err
		}
	}
	return s.observeClaude(ctx, current, currentRaw)
}
func (s *selected) requireEmptyNativeTree(ctx context.Context, relative string) error {
	if runtime.GOOS == "windows" {
		return s.windowsClaudePrivateTree(ctx, relative, nil, true)
	}
	mode, err := s.target.EntryKind(relative)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !mode.IsDir() {
		return ErrConflict
	}
	root, err := s.target.SelectMetadata(ctx, relative, safeio.MetadataObserve)
	if err != nil {
		return err
	}
	defer root.Close()
	count := 0
	err = filepath.WalkDir(s.claudeActualPath(relative), func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		count++
		if count > 256 {
			return ErrConflict
		}
		if entry.Type()&fs.ModeSymlink != 0 || !entry.IsDir() {
			return errors.New("foreign native source/cache resources are preserved")
		}
		return nil
	})
	if err != nil {
		return err
	}
	return root.Check(ctx, s.target, relative)
}

// Unknown pre-authorization artifacts have no owner proof. Both the read-only
// recovery plan and the writer preserve them and keep the obligation visible,
// instead of calling an abort settled and blocking only the later install.
func (s *selected) checkClaudeAbortedTrees(ctx context.Context, o *operation, prior receipt) error {
	if o.Proposal.Claude == nil {
		return nil
	}
	for _, root := range []string{o.Proposal.Claude.SourceRoot, o.Proposal.Claude.CacheRoot} {
		if prior.Claude != nil && (root == prior.Claude.SourceRoot || root == prior.Claude.CacheRoot) {
			continue
		}
		expected, err := s.claudeResources(o.Source, o.Proposal.Claude)
		if err != nil {
			return errors.Join(ErrRecovery, err)
		}
		if err := s.requireAbortedClaudeTree(ctx, o, root, expected, prior); err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	return nil
}

// requireAbortedClaudeTree accepts only the candidate files recorded by the
// interrupted operation. A timed-out compensation may leave some of those
// files in place; they are not foreign just because the prior receipt was a
// skills-only fallback. Unrecorded files remain a recovery blocker.
func (s *selected) requireAbortedClaudeTree(ctx context.Context, o *operation, relative string, expected []resource, prior receipt) error {
	wanted := map[string]resource{}
	directories := map[string]bool{relative: true}
	for _, item := range expected {
		if !strings.HasPrefix(item.Path, relative+"/") {
			continue
		}
		wanted[item.Path] = item
		for dir := path.Dir(item.Path); dir == relative || strings.HasPrefix(dir, relative+"/"); dir = path.Dir(dir) {
			directories[dir] = true
			if dir == relative {
				break
			}
		}
	}
	allowed := map[string]bool{}
	priorProofs := map[string]safeio.PublicationProof{}
	for _, proof := range prior.Resources {
		if strings.HasPrefix(proof.Path, relative+"/") {
			priorProofs[proof.Path] = proof
		}
	}
	if len(priorProofs) > 0 {
		if prior.Revision == 0 || prior.Source != o.Source || prior.Lifecycle == nil || len(prior.Links) == 0 || prior.Claude != nil || prior.Codex != nil {
			return ErrConflict
		}
	}
	for _, proof := range priorProofs {
		item, ok := wanted[proof.Path]
		if !ok || proof.SHA != item.SHA256 || proof.Mode != item.Mode {
			return ErrConflict
		}
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return err
		}
		allowed[proof.Path], allowed[proof.Anchor], allowed[proof.Temporary] = true, true, true
	}
	for _, entry := range o.Entries {
		if entry.Current == nil || !strings.HasPrefix(entry.Current.Path, relative+"/") {
			continue
		}
		item, ok := wanted[entry.Current.Path]
		if !ok || entry.Current.SHA != item.SHA256 || entry.Current.Mode != item.Mode {
			return ErrConflict
		}
		if err := s.target.CheckPublication(ctx, *entry.Current); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		allowed[entry.Current.Path], allowed[entry.Current.Anchor], allowed[entry.Current.Temporary] = true, true, true
	}
	return s.marketplacePrivateTreeDirectories(ctx, relative, allowed, directories, len(allowed) == 0)
}
func (s *selected) verifyClaudeInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if runtime.GOOS == "windows" {
		return s.verifyWindowsClaudeInventory(ctx, r, extras)
	}
	if r.Claude == nil {
		return nil
	}
	for _, relative := range []string{r.Claude.SourceRoot, r.Claude.CacheRoot} {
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
		err = filepath.WalkDir(s.claudeActualPath(relative), func(absolute string, entry fs.DirEntry, walkErr error) error {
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
					return errors.New("unknown Claude package directory is preserved")
				}
				return nil
			}
			if !entry.Type().IsRegular() || !allowed[name] {
				return errors.New("unknown Claude package/cache file is preserved")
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

func (s *selected) postflightClaude(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.Claude == nil {
		return nil
	}
	if err := s.checkClaudeSDK(ctx); err != nil {
		return err
	}
	if err := s.verifyClaudeInventory(ctx, r, extras); err != nil {
		return err
	}
	environment := map[string]string{}
	for key, value := range s.options.Environment {
		environment[key] = value
	}
	environment["HOME"], environment["USERPROFILE"], environment["CLAUDE_CONFIG_DIR"] = s.options.Homes.UserHome, s.options.Homes.UserHome, s.options.TargetRoot
	environment["DISABLE_AUTOUPDATER"], environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1", "1"
	rows, status := environmentstatus.ClaudePluginInventory(ctx, s.options.TargetRoot, environmentstatus.Options{Root: s.options.Root, Homes: s.options.Homes, Tools: []string{"claude"}, Scope: "global", Now: s.options.Now, Environment: environment}, s.claude.command)
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return err
	}
	if status != "present" {
		return errors.New("Claude native SDK inventory is " + status)
	}
	selected := 0
	for _, row := range rows {
		var id, scope, version, install string
		var enabled bool
		if json.Unmarshal(row["id"], &id) != nil || id != "tenetora@tenetora-local" {
			continue
		}
		if json.Unmarshal(row["scope"], &scope) != nil {
			return ErrConflict
		}
		if scope != "user" {
			continue
		}
		selected++
		if json.Unmarshal(row["version"], &version) != nil || json.Unmarshal(row["installPath"], &install) != nil || json.Unmarshal(row["enabled"], &enabled) != nil || !enabled || version != r.Source.Version || install != s.claudeActualPath(r.Claude.CacheRoot) {
			return errors.New("Claude native SDK did not confirm the exact enabled user package")
		}
		if value, present := row["readFromFolder"]; present && !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			var folder string
			if json.Unmarshal(value, &folder) != nil || (folder != s.claudeActualPath(r.Claude.SourceRoot) && folder != install) {
				return errors.New("Claude native SDK selected an external active folder")
			}
		}
	}
	if selected != 1 {
		return errors.New("Claude native SDK user registration is missing or ambiguous")
	}
	if err := s.checkClaudeSDK(ctx); err != nil {
		return err
	}
	s.claude.verified = true
	s.claude.association = "not-observed"
	return s.checkRoots(ctx, true)
}

func (s *selected) claudeLoosePath(name string) bool {
	prefix := path.Join(s.binding.Target, "skills") + "/"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	for _, skill := range tenetora.LifecycleSkills() {
		for _, leaf := range []string{"SKILL.md", "VERSION"} {
			if name == path.Join(s.binding.Target, "skills", skill, leaf) {
				return true
			}
		}
	}
	return false
}
func (s *selected) retireClaudeFallback(ctx context.Context, o *operation, current receipt) error {
	if !claudeGlobal(s.options.Tool, s.options.Scope) || o.Proposal.Claude == nil || current.Revision == 0 || current.Claude != nil || emptyRestoredLifecycle(current) {
		return nil
	}
	proofs := []safeio.PublicationProof{}
	for _, proof := range current.Resources {
		if s.claudeLoosePath(proof.Path) {
			proofs = append(proofs, proof)
		}
	}
	if len(current.Links) > 9 || len(proofs) != (9-len(current.Links))*2 {
		return ErrConflict
	}
	for _, p := range proofs {
		if !s.claudeLoosePath(p.Path) || s.target.CheckPublication(ctx, p) != nil {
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

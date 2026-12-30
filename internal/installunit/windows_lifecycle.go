package installunit

import (
	"context"
	"errors"
	"io/fs"
	"runtime"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/opencodeintegration"
	"github.com/lcgyl/tenetora/internal/piintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"path"
)

func windowsLifecycleRequest(o Options) bool {
	if windowsClaudeRequest(o) {
		return true
	}
	if windowsCodexRequest(o) {
		return true
	}
	return (o.Action == "install" || o.Action == "update") && (zcodeGlobal(o.Tool, o.Scope) || dshUnitScope(o.Tool, o.Scope) || supportedLifecycleScope(o.Tool, o.Scope) || (windowsPrivateRuntimeAdapter(o.Tool) || o.Tool == "cursor") && (o.Scope == "global" || o.Scope == "project")) && !codexProject(o) && o.codexOldProfile == nil && (o.Mode == "copy" || o.Mode == "auto" || o.Mode == "symlink")
}

// Select only the existing intrinsic lifecycle or complete private runtime surface.
// Recheck after native routing so no request borrows an arbitrary target by
// starting at an intrinsic lifecycle scope.
func windowsLifecycleTarget(o Options) error {
	if !windowsLifecycleRequest(o) {
		return ErrUnsupported
	}
	canonicalOptions := o
	canonicalOptions.TargetRoot = ""
	canonical, err := selectedTarget(canonicalOptions)
	if err != nil || o.TargetRoot != canonical {
		return ErrUnsupported
	}
	return nil
}

// OpenCode and Pi publish a complete private runtime file plus lifecycle
// skills. Cursor's shared hooks document and native plugin outputs have their
// own contracts and cannot enter this private-only shape.
func windowsPrivateRuntimeAdapter(tool string) bool { return tool == "opencode" || tool == "pi" }

func (s *selected) windowsPrivateResourceCount() int {
	if windowsPrivateRuntimeAdapter(s.options.Tool) && !s.runtimeShadow() {
		return 2*len(tenetora.LifecycleSkills()) + 1
	}
	return 2 * len(tenetora.LifecycleSkills())
}

func (s *selected) windowsRuntimeResourcePath() string {
	if s.options.Tool == "opencode" {
		return path.Join(s.binding.Target, "plugins/tenetora.js")
	}
	return path.Join(s.binding.Target, "extensions/tenetora.ts")
}

func (s *selected) windowsPrivateUnitPaths(source sourceIdentity, spec *lifecycleModes) (map[string]bool, error) {
	paths, err := s.lifecyclePaths(source, spec)
	if err != nil {
		return nil, err
	}
	if windowsPrivateRuntimeAdapter(s.options.Tool) && !s.runtimeShadow() {
		paths[s.windowsRuntimeResourcePath()] = true
	}
	return paths, nil
}

// Historical headers establish only an exact named private shape. Current
// template bytes are publishing expectations; a historical intent obtains its
// version authority from its retained terminal or exact controller witness.
func (s *selected) windowsPrivateResourceHeaders(headers []resource, source sourceIdentity, spec *lifecycleModes) bool {
	paths, err := s.windowsPrivateUnitPaths(source, spec)
	if err != nil || len(paths) != len(headers) {
		return false
	}
	seen := map[string]bool{}
	for _, r := range headers {
		if !paths[r.Path] || seen[r.Path] || r.Mode != 0600 || !hashPattern.MatchString(r.SHA256) {
			return false
		}
		seen[r.Path] = true
	}
	return true
}

func (s *selected) windowsCurrentRuntimeResourceMatches() bool {
	if !windowsPrivateRuntimeAdapter(s.options.Tool) || s.runtimeShadow() {
		return true
	}
	var raw []byte
	var err error
	source := s.executionIdentity
	if s.options.Tool == "opencode" {
		raw, err = opencodeintegration.ExpectedResource(s.options.Homes.RuntimeHome, source.Version, runtime.GOOS, source.ManifestSHA256, source.SourceSHA256)
	} else {
		raw, err = piintegration.ExpectedResource(s.options.Homes.RuntimeHome, source.Version, runtime.GOOS, source.ManifestSHA256, source.SourceSHA256)
	}
	if err != nil {
		return false
	}
	for _, r := range s.resources {
		if r.Path == s.windowsRuntimeResourcePath() {
			return r.Mode == 0600 && r.SHA256 == digest(raw)
		}
	}
	return false
}

func windowsAllLinks(spec *lifecycleModes) bool {
	return windowsUniformKind(spec) == "symlink"
}

func windowsUniformKind(spec *lifecycleModes) string {
	if spec == nil || len(spec.Skills) != len(tenetora.LifecycleSkills()) {
		return ""
	}
	kind := spec.Skills[0].Kind
	if kind != "copy" && kind != "symlink" {
		return ""
	}
	for _, item := range spec.Skills {
		if item.Kind != kind {
			return ""
		}
	}
	return kind
}

func (s *selected) windowsResolvedShape() error {
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsClaudeResolvedShape()
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsZcodeResolvedShape()
	}
	if s.options.Tool == "codex" {
		return s.windowsCodexResolvedShape()
	}
	if dshUnitScope(s.options.Tool, s.options.Scope) {
		return s.windowsDSHResolvedShape()
	}
	if s.options.Tool == "cursor" {
		return s.windowsCursorResolvedShape()
	}
	if !windowsLifecycleRequest(s.options) || len(s.resources) != s.windowsPrivateResourceCount() {
		return ErrUnsupported
	}
	if _, err := s.lifecyclePaths(s.executionIdentity, s.lifecycle); err != nil {
		return err
	}
	if !s.windowsPrivateResourceHeaders(s.resources, s.executionIdentity, s.lifecycle) || !s.windowsCurrentRuntimeResourceMatches() {
		return ErrConflict
	}
	if s.options.Mode == "copy" && !allLifecycleCopies(s.lifecycle) || s.options.Mode == "symlink" && s.options.Action == "update" && !windowsAllLinks(s.lifecycle) {
		return ErrUnsupported
	}
	for _, r := range s.resources {
		if r.Mode != 0600 {
			return ErrUnsupported
		}
	}
	return nil
}

func (s *selected) windowsIntentShape(i intent) error {
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsClaudeIntentShape(i)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsZcodeIntentShape(i)
	}
	if s.options.Tool == "codex" {
		return s.windowsCodexIntentShape(i)
	}
	if dshUnitScope(s.options.Tool, s.options.Scope) {
		return s.windowsDSHIntentShape(i)
	}
	if s.options.Tool == "cursor" {
		return s.windowsCursorIntentShape(i)
	}
	if !windowsLifecycleRequest(s.options) || i.Revision == 0 || (i.Revision == 1) != (i.PreviousReceiptSHA256 == "") || !validSource(i.Source) || len(i.ModeChanges) > 9 || i.Lifecycle == nil ||
		i.Cursor != nil || i.Claude != nil || i.Codex != nil || i.CodexProject != nil || i.DSH != nil || i.ZCode != nil || len(i.Resources) != s.windowsPrivateResourceCount() {
		return ErrUnsupported
	}
	if (len(i.ModeChanges) > 0 && i.Revision == 1) || s.windowsModeChangesShape(i.ModeChanges, i.Lifecycle) != nil || !s.windowsPrivateResourceHeaders(i.Resources, i.Source, i.Lifecycle) {
		return ErrConflict
	}
	for _, r := range i.Resources {
		if r.Mode != 0600 {
			return ErrUnsupported
		}
	}
	return nil
}

func (s *selected) windowsOperationShape(o operation) error {
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsClaudeOperationShape(o)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsZcodeOperationShape(o)
	}
	if s.options.Tool == "codex" {
		return s.windowsCodexOperationShape(o)
	}
	if dshUnitScope(s.options.Tool, s.options.Scope) {
		return s.windowsDSHOperationShape(o)
	}
	if s.options.Tool == "cursor" {
		return s.windowsCursorOperationShape(o)
	}
	if !windowsLifecycleRequest(s.options) || o.Revision == 0 || len(o.ModeChanges) > 9 || !validSource(o.Source) || o.Proposal.Lifecycle == nil ||
		o.Proposal.Claude != nil || o.Proposal.Codex != nil || o.Proposal.CodexProject != nil || o.Proposal.DSH != nil || o.Proposal.ZCode != nil || len(o.Entries) > 2*len(tenetora.LifecycleSkills())+1 || len(o.LinkEntries) > 9 {
		return ErrUnsupported
	}
	allowed, err := s.windowsPrivateUnitPaths(o.Source, o.Proposal.Lifecycle)
	if err != nil {
		return err
	}
	desired := map[string]bool{}
	for name := range allowed {
		desired[name] = true
	}
	priorProofs := map[string]safeio.PublicationProof{}
	priorLinks := map[string]safeio.SymlinkProof{}
	if len(o.PreviousReceipt) == 0 {
		if o.Revision != 1 {
			return ErrConflict
		}
	} else {
		prior, err := s.decodeReceipt(o.PreviousReceipt)
		if err != nil {
			return err
		}
		if prior.Revision == ^uint64(0) || o.Revision != prior.Revision+1 {
			return ErrUnsupported
		}
		for _, p := range prior.Resources {
			allowed[p.Path] = true
			priorProofs[p.Path] = p
		}
		for _, p := range prior.Links {
			priorLinks[p.Path] = p
		}
	}
	changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
	for n := range changes {
		changes[n].CreatedDirectory = nil
	}
	if err := s.windowsModeChangesShape(o.ModeChanges, o.Proposal.Lifecycle); err != nil {
		return err
	}
	if err := s.validateLifecycleChanges(&o, intent{Lifecycle: o.Proposal.Lifecycle, ModeChanges: changes}); err != nil {
		return err
	}
	if allLifecycleCopies(o.Proposal.Lifecycle) && len(o.LinkEntries) != 0 {
		return ErrUnsupported
	}
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		if !allowed[p.Path] || seen[p.Path] || p.Mode != 0600 || p.NativeProfile != "" {
			return ErrConflict
		}
		seen[p.Path] = true
		known := false
		if old, ok := priorProofs[p.Path]; ok && old == p {
			known = true
		}
		if desired[p.Path] {
			for _, e := range o.Entries {
				if e.Path == p.Path && e.Current != nil && *e.Current == p {
					known = true
				}
			}
		}
		if !known {
			return ErrConflict
		}
	}
	for _, e := range o.Entries {
		if e.Retirement != nil && !s.runtimeRetirement(o.Proposal.Runtime, e.Path) {
			return ErrUnsupported
		}
		if !desired[e.Path] && !s.runtimeRetirement(o.Proposal.Runtime, e.Path) {
			return ErrConflict
		}
		if e.Previous != nil {
			old, ok := priorProofs[e.Path]
			if !ok || old != *e.Previous {
				return ErrConflict
			}
		}
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil && (p.Mode != 0600 || p.NativeProfile != "") {
				return ErrUnsupported
			}
		}
	}
	for _, e := range o.LinkEntries {
		if e.Previous != nil {
			old, ok := priorLinks[e.Path]
			if !ok || string(encode(old)) != string(encode(*e.Previous)) {
				return ErrConflict
			}
		}
	}
	return nil
}

func (s *selected) windowsReceiptShape(r receipt) error {
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsClaudeReceiptShape(r)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.windowsZcodeReceiptShape(r)
	}
	if s.options.Tool == "codex" {
		return s.windowsCodexReceiptShape(r)
	}
	if dshUnitScope(s.options.Tool, s.options.Scope) {
		return s.windowsDSHReceiptShape(r)
	}
	if s.options.Tool == "cursor" {
		return s.windowsCursorReceiptShape(r)
	}
	if _, err := s.lifecyclePaths(r.Source, r.Lifecycle); err != nil {
		return err
	}
	links := 0
	for _, item := range r.Lifecycle.Skills {
		if item.Kind == "symlink" {
			links++
		}
	}
	if !windowsLifecycleRequest(s.options) || r.Revision == 0 || !validSource(r.Source) || len(r.Resources) != s.windowsPrivateResourceCount() || len(r.Links) != links ||
		r.Claude != nil || r.Codex != nil || r.CodexProject != nil || r.DSH != nil || r.ZCode != nil {
		return ErrUnsupported
	}
	headers := make([]resource, 0, len(r.Resources))
	for _, p := range r.Resources {
		if p.Mode != 0600 || p.NativeProfile != "" {
			return ErrUnsupported
		}
		headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
	}
	if !s.windowsPrivateResourceHeaders(headers, r.Source, r.Lifecycle) {
		return ErrConflict
	}
	return nil
}

// Only consume facts obtained through MetadataPrivateOwned and retain Check
// around all uses. Windows real owner/protected DACL policy comes from that
// selected purpose; its displayed Go permissions are never ACL authority.
func privateFactsMatch(f safeio.MetadataFacts, kind string, want fs.FileMode) bool {
	if f.Kind != kind || !f.OwnerVerified {
		return false
	}
	if runtime.GOOS == "windows" {
		return f.NativeID != "" && (kind == "directory" && want == 0700 || kind == "file" && want == 0600)
	}
	return f.Mode.Perm() == want
}

func (s *selected) verifyWindowsPrivateResource(ctx context.Context, proof safeio.PublicationProof) (returned error) {
	return s.verifyWindowsPrivateProofFile(ctx, proof, proof.Path)
}

func (s *selected) verifyWindowsPrivateProofFile(ctx context.Context, proof safeio.PublicationProof, relative string) error {
	_, input, err := s.selectWindowsPrivateProofInput(ctx, proof, relative)
	if err != nil {
		return err
	}
	defer input.Close()
	return input.Check(ctx, s.target, relative)
}

func (s *selected) selectWindowsPrivateProofInput(ctx context.Context, proof safeio.PublicationProof, relative string) ([]byte, *safeio.InputVersion, error) {
	if s.claudeDocument(proof.Path) {
		if !s.windowsClaudeProofProfile(proof) {
			return nil, nil, ErrConflict
		}
		return s.target.SelectPublicationInput(ctx, proof, relative, s.resourceLimit(proof.Path))
	}
	if s.zcodeDocument(proof.Path) {
		if !s.windowsZcodeProofProfile(proof) {
			return nil, nil, ErrConflict
		}
		return s.target.SelectPublicationInput(ctx, proof, relative, s.resourceLimit(proof.Path))
	}
	if s.windowsCodexSharedPath(proof.Path) {
		if !s.windowsCodexProofProfile(proof) {
			return nil, nil, ErrConflict
		}
		return s.target.SelectPublicationInput(ctx, proof, relative, s.resourceLimit(proof.Path))
	}
	if s.dshPatch(proof.Path) {
		if !s.windowsDSHProofProfile(proof) {
			return nil, nil, ErrConflict
		}
		return s.target.SelectPublicationInput(ctx, proof, relative, s.resourceLimit(proof.Path))
	}
	if s.cursorHooks(proof.Path) {
		if !s.windowsCursorProofProfile(proof) {
			return nil, nil, ErrConflict
		}
		return s.target.SelectPublicationInput(ctx, proof, relative, s.resourceLimit(proof.Path))
	}
	if proof.Mode != 0600 || proof.NativeProfile != "" {
		return nil, nil, ErrUnsupported
	}
	if err := s.target.CheckPublicationFile(ctx, proof, relative); err != nil {
		return nil, nil, err
	}
	meta, err := s.target.SelectMetadata(ctx, relative, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil || !privateFactsMatch(facts, "file", 0600) || facts.NativeID != proof.FileID {
		return nil, nil, ErrConflict
	}
	if err := meta.Check(ctx, s.target, relative); err != nil {
		return nil, nil, err
	}
	raw, input, err := s.target.SelectInputFromMetadata(ctx, relative, s.resourceLimit(proof.Path), meta)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) ([]byte, *safeio.InputVersion, error) {
		return nil, nil, errors.Join(err, input.Close())
	}
	read, err := input.Facts()
	if err != nil || read.NativeID != facts.NativeID || digest(raw) != proof.SHA {
		return fail(ErrConflict)
	}
	if err := input.Check(ctx, s.target, relative); err != nil {
		return fail(err)
	}
	if err := meta.Check(ctx, s.target, relative); err != nil {
		return fail(err)
	}
	if err := s.target.CheckPublicationFile(ctx, proof, relative); err != nil {
		return fail(err)
	}
	return raw, input, nil
}

func removalMatchesPublication(r safeio.RemovalProof, p safeio.PublicationProof) bool {
	if r.FileID == "" && r.ParentID == "" && r.Anchor == "" && r.ReceiptFileID == "" {
		return runtime.GOOS != "windows"
	}
	return runtime.GOOS == "windows" && p.Mode == 0600 && p.NativeProfile == "" && r.FileID == p.FileID && r.ParentID == p.ParentID && r.Anchor == p.Anchor && r.ReceiptFileID != ""
}

func (s *selected) windowsControllerResourceVersionsMatch(i intent, expected []resource) bool {
	return s.validateLifecycleIntent(i) == nil && s.windowsPrivateResourceHeaders(i.Resources, i.Source, i.Lifecycle) && sameResourceVersions(i.Resources, expected)
}

// These are only journal shape checks. The immutable intent and decoded prior
// receipt remain the authority for every conversion in validateLifecycleChanges.
func (s *selected) windowsModeChangesShape(changes []lifecycleModeChange, spec *lifecycleModes) error {
	if spec == nil || len(spec.Skills) != 9 || len(changes) > 9 {
		return ErrConflict
	}
	kinds := map[string]string{}
	for _, item := range spec.Skills {
		kinds[item.Path] = item.Kind
	}
	seen := map[string]bool{}
	for _, change := range changes {
		if seen[change.Path] || kinds[change.Path] != change.ToKind || change.FromKind == change.ToKind {
			return ErrConflict
		}
		seen[change.Path] = true
		if change.FromKind == "copy" {
			if change.ToKind != "symlink" || !nativeIDPattern.MatchString(change.BeforeDirectoryID) || change.BeforeLink != nil {
				return ErrConflict
			}
		} else if change.FromKind == "symlink" {
			if change.ToKind != "copy" || change.BeforeLink == nil || change.BeforeDirectoryID != "" {
				return ErrConflict
			}
		} else {
			return ErrConflict
		}
	}
	return nil
}

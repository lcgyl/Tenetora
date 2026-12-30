package installunit

import (
	"bytes"
	"context"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Codex retains its native profile, explicit project fallback and intrinsic
// project skills routes. These checks describe journal geometry only; the
// original controller, publication witnesses and SDK postflight grant authority.
func windowsCodexRequest(o Options) bool {
	return o.Tool == "codex" && (o.Scope == "global" || o.Scope == "project") &&
		(o.Action == "install" || o.Action == "update") && (o.Mode == "copy" || o.Mode == "auto" || o.Mode == "symlink")
}

func (s *selected) windowsCodexRecordView(native *codexSpec, projects []codexProjectSpec) *selected {
	view := *s
	view.resources = nil
	if codexGlobal(s.options.Tool, s.options.Scope) {
		mode := "skills-only"
		if native != nil {
			mode = "native"
		}
		view.codex = &codexInput{mode: mode, spec: native}
	}
	for _, p := range projects {
		view.resources = append(view.resources, resource{Path: p.Path})
	}
	return &view
}

func (s *selected) windowsCodexPaths(source sourceIdentity, modes *lifecycleModes, native *codexSpec, primary *codexProjectSpec, others []codexProjectSpec) (map[string]bool, error) {
	if !windowsCodexRequest(s.options) || !validSource(source) || (primary != nil) != (s.codexProject != nil) {
		return nil, ErrConflict
	}
	projects := s.codexAllProjectSpecs(primary, others)
	view := s.windowsCodexRecordView(native, projects)
	paths := map[string]bool{}
	if native != nil {
		if !codexGlobal(s.options.Tool, s.options.Scope) || modes != nil || !s.validCodexSpec(native, source) {
			return nil, ErrConflict
		}
		expected, err := view.codexResources(source, native)
		if err != nil {
			return nil, err
		}
		for _, r := range expected {
			paths[r.Path] = true
		}
	} else {
		var err error
		if modes == nil {
			modes = view.legacyCopyModes()
		}
		paths, err = view.lifecyclePaths(source, modes)
		if err != nil || len(paths) != 18 {
			return nil, ErrConflict
		}
	}
	for _, p := range projects {
		if !s.validCodexRecordedProject(p) || paths[p.Path] || native != nil && p.Mode != "off" || !codexCanonicalGlobal(s.options) && (len(others) != 0 || p.Path != s.codexProjectPath() || p.ProjectID != s.codexProject.spec.ProjectID) {
			return nil, ErrConflict
		}
		paths[p.Path] = true
	}
	return paths, nil
}

func (s *selected) windowsCodexSharedPath(name string) bool {
	return s.codexDocument(name) || s.codexProjectDocument(name)
}

func (s *selected) windowsCodexProofProfile(p safeio.PublicationProof) bool {
	if !s.windowsCodexSharedPath(p.Path) {
		return p.Mode == 0600 && p.NativeProfile == ""
	}
	if p.NativeProfile == "" {
		return p.Mode == 0600
	}
	const prefix = "windows-file-access-v1-"
	return windowsCursorMode(p.Mode) && strings.HasPrefix(p.NativeProfile, prefix) && hashPattern.MatchString(strings.TrimPrefix(p.NativeProfile, prefix))
}

func (s *selected) windowsCodexHeaders(headers []resource, source sourceIdentity, modes *lifecycleModes, native *codexSpec, primary *codexProjectSpec, others []codexProjectSpec) bool {
	paths, err := s.windowsCodexPaths(source, modes, native, primary, others)
	if err != nil || len(paths) != len(headers) {
		return false
	}
	for _, r := range headers {
		if !paths[r.Path] || !hashPattern.MatchString(r.SHA256) || s.windowsCodexSharedPath(r.Path) && !windowsCursorMode(r.Mode) || !s.windowsCodexSharedPath(r.Path) && r.Mode != 0600 {
			return false
		}
		delete(paths, r.Path)
	}
	return len(paths) == 0
}

func (s *selected) windowsCodexResolvedShape() error {
	var native *codexSpec
	if s.codex != nil && s.codex.mode == "native" {
		spec := s.codexSpec(s.executionIdentity, "pending")
		native = &spec
	}
	var primary *codexProjectSpec
	var others []codexProjectSpec
	if s.codexProject != nil {
		p := s.codexProject.spec
		// Selection has not merged user documents yet. These local shape-only
		// fields never become a persisted ownership record or verification fact.
		p.Mode, p.Fingerprint = "off", strings.Repeat("0", 64)
		primary = &p
		for _, other := range s.codexProject.others {
			others = append(others, other.spec)
		}
	}
	if !s.windowsCodexHeaders(s.resources, s.executionIdentity, s.lifecycle, native, primary, others) {
		return ErrConflict
	}
	if s.lifecycle != nil && (s.options.Mode == "copy" && !allLifecycleCopies(s.lifecycle) || s.options.Mode == "symlink" && s.options.Action == "update" && !windowsAllLinks(s.lifecycle)) {
		return ErrUnsupported
	}
	return nil
}

func (s *selected) windowsCodexIntentShape(i intent) error {
	var primary *codexProjectSpec
	if i.CodexProject != nil {
		primary = &i.CodexProject.Spec
	}
	if !windowsCodexRequest(s.options) || i.Revision == 0 || (i.Revision == 1) != (i.PreviousReceiptSHA256 == "") || i.Cursor != nil || i.Claude != nil || i.DSH != nil || i.ZCode != nil || i.Runtime != nil || !s.windowsCodexHeaders(i.Resources, i.Source, i.Lifecycle, codexIntentSpec(i.Codex), primary, projectOtherSpecs(i.CodexProject)) {
		return ErrUnsupported
	}
	view := s.windowsCodexRecordView(codexIntentSpec(i.Codex), s.codexAllProjectSpecs(primary, projectOtherSpecs(i.CodexProject)))
	if view.validateCodexIntent(i) != nil {
		return ErrConflict
	}
	if i.Lifecycle == nil {
		if len(i.ModeChanges) != 0 && (i.Revision == 1 || !s.marketplaceNativeRetirement(i) || !windowsCodexRetirementChangesShape(i.ModeChanges)) {
			return ErrConflict
		}
	} else if len(i.ModeChanges) > 0 && i.Revision == 1 || s.windowsModeChangesShape(i.ModeChanges, i.Lifecycle) != nil {
		return ErrConflict
	}
	if i.Codex != nil && i.Codex.Document.Before != nil && !s.windowsCodexProofProfile(*i.Codex.Document.Before) {
		return ErrConflict
	}
	for _, p := range codexIntentProjects(i.CodexProject) {
		if p.Before != nil && !s.windowsCodexProofProfile(*p.Before) {
			return ErrConflict
		}
	}
	return nil
}

func (s *selected) windowsCodexReceiptShape(r receipt) error {
	if !windowsCodexRequest(s.options) || r.Revision == 0 || r.Claude != nil || r.DSH != nil || r.ZCode != nil || r.Runtime != nil || r.CursorRetirement != nil || !s.windowsCodexHeaders(receiptHeaders(r), r.Source, r.Lifecycle, r.Codex, r.CodexProject, r.CodexProjects) {
		return ErrUnsupported
	}
	links := 0
	if r.Lifecycle != nil {
		for _, item := range r.Lifecycle.Skills {
			if item.Kind == "symlink" {
				links++
			}
		}
	}
	if len(r.Links) != links {
		return ErrConflict
	}
	for _, p := range r.Resources {
		if !s.windowsCodexProofProfile(p) {
			return ErrConflict
		}
	}
	return nil
}

func (s *selected) windowsCodexOperationShape(o operation) error {
	if !windowsCodexRequest(s.options) || o.Revision == 0 || !validSource(o.Source) || o.Proposal.Claude != nil || o.Proposal.DSH != nil || o.Proposal.ZCode != nil || o.Proposal.Runtime != nil || o.Proposal.CursorRetirement != nil || len(o.Entries) > 128 || len(o.ModeChanges) > 9 || len(o.LinkEntries) > 9 {
		return ErrUnsupported
	}
	desired, err := s.windowsCodexPaths(o.Source, o.Proposal.Lifecycle, o.Proposal.Codex, o.Proposal.CodexProject, o.Proposal.CodexProjects)
	if err != nil {
		return err
	}
	priorProofs := map[string]safeio.PublicationProof{}
	priorLinks := map[string]safeio.SymlinkProof{}
	if len(o.PreviousReceipt) == 0 {
		if o.Revision != 1 {
			return ErrConflict
		}
	} else {
		prior, err := s.decodeReceipt(o.PreviousReceipt)
		if err != nil || prior.Revision == ^uint64(0) || o.Revision != prior.Revision+1 {
			return ErrConflict
		}
		for _, p := range prior.Resources {
			priorProofs[p.Path] = p
		}
		for _, p := range prior.Links {
			priorLinks[p.Path] = p
		}
	}
	extraFiles, extraLinks, err := s.windowsCodexAdditionalPrior(o)
	if err != nil {
		return err
	}
	for name, p := range extraFiles {
		priorProofs[name] = p
	}
	for name, p := range extraLinks {
		priorLinks[name] = p
	}
	if o.Proposal.Lifecycle == nil {
		if len(o.LinkEntries) != 0 || len(o.ModeChanges) != 0 && (o.Proposal.Codex == nil || !windowsCodexRetirementChangesShape(o.ModeChanges)) {
			return ErrConflict
		}
		changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
		for n := range changes {
			changes[n].CreatedDirectory = nil
		}
		i := intent{Source: o.Source, ModeChanges: changes}
		if o.Proposal.Codex != nil {
			i.Codex = &codexIntent{Spec: *o.Proposal.Codex}
		}
		if o.Proposal.CodexProject != nil {
			i.CodexProject = &codexProjectIntent{Spec: *o.Proposal.CodexProject}
			for _, p := range o.Proposal.CodexProjects {
				i.CodexProject.Others = append(i.CodexProject.Others, &codexProjectIntent{Spec: p})
			}
		}
		if len(o.ModeChanges) != 0 && s.validateLifecycleChanges(&o, i) != nil {
			return ErrConflict
		}
	} else {
		changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
		for n := range changes {
			changes[n].CreatedDirectory = nil
		}
		if s.windowsModeChangesShape(o.ModeChanges, o.Proposal.Lifecycle) != nil || s.validateLifecycleChanges(&o, intent{Lifecycle: o.Proposal.Lifecycle, ModeChanges: changes}) != nil || allLifecycleCopies(o.Proposal.Lifecycle) && len(o.LinkEntries) != 0 {
			return ErrConflict
		}
	}
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		if seen[p.Path] || !s.windowsCodexProofProfile(p) {
			return ErrConflict
		}
		seen[p.Path] = true
		known := priorProofs[p.Path] == p
		if desired[p.Path] {
			for _, e := range o.Entries {
				known = known || e.Path == p.Path && e.Current != nil && *e.Current == p
			}
		}
		if !known {
			return ErrConflict
		}
	}
	for _, e := range o.Entries {
		retirement := o.Proposal.Codex != nil && s.codexLoosePath(e.Path)
		if !desired[e.Path] && !retirement || e.Retirement != nil && !retirement {
			return ErrConflict
		}
		if e.Previous != nil && !s.windowsCodexSharedPath(e.Path) {
			if old, ok := priorProofs[e.Path]; !ok || old != *e.Previous {
				return ErrConflict
			}
		}
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil && (p.Path != e.Path || !s.windowsCodexProofProfile(*p)) {
				return ErrConflict
			}
		}
		if s.windowsCodexSharedPath(e.Path) && e.Current != nil {
			if e.Previous == nil {
				if e.Current.Mode != 0600 || e.Current.NativeProfile != "" {
					return ErrConflict
				}
			} else if e.Current.Mode != e.Previous.Mode || e.Current.NativeProfile != e.Previous.NativeProfile {
				return ErrConflict
			}
		}
	}
	for _, e := range o.LinkEntries {
		if e.Previous != nil {
			if old, ok := priorLinks[e.Path]; !ok || !bytes.Equal(encode(old), encode(*e.Previous)) {
				return ErrConflict
			}
		}
	}
	return nil
}

// The original operation validator also obtains these exact witnesses from
// the immutable intent. An adopted first transaction has no PreviousReceipt;
// an unchanged other project has no write entry but a fresh actual Before.
// Neither case may borrow a proof from the renderer or an unrelated intent.
func (s *selected) windowsCodexAdditionalPrior(o operation) (map[string]safeio.PublicationProof, map[string]safeio.SymlinkProof, error) {
	files := map[string]safeio.PublicationProof{}
	links := map[string]safeio.SymlinkProof{}
	if !codexCanonicalGlobal(s.options) || !idPattern.MatchString(o.ID) || !hashPattern.MatchString(o.IntentSHA256) {
		return files, links, nil // Shape-only fixtures carry no additional authority.
	}
	if s.home == nil {
		return nil, nil, ErrConflict
	}
	ctx := context.Background()
	w, err := readWire(ctx, s.home, s.intentPath(o.ID))
	if err != nil {
		return nil, nil, err
	}
	defer w.close()
	var i intent
	if !w.present || digest(w.raw) != o.IntentSHA256 || strictjson.Decode(w.raw, &i) != nil || i.Format != operationFormat || i.ID != o.ID || i.Binding != s.binding || i.Binding != o.Binding || i.Revision != o.Revision || i.Source != o.Source || i.PreviousReceiptSHA256 != optionalDigest(o.PreviousReceipt) {
		return nil, nil, ErrConflict
	}
	if err := s.validateCodexProjectIntent(i); err != nil {
		return nil, nil, err
	}
	if i.CodexProject != nil {
		for _, p := range i.CodexProject.Others {
			if p.Before != nil {
				files[p.Before.Path] = *p.Before
			}
		}
	}
	if i.CodexAdoption != nil {
		if len(o.PreviousReceipt) != 0 || o.Revision != 1 || s.validateCodexAdoption(i) != nil {
			return nil, nil, ErrConflict
		}
		for _, p := range i.CodexAdoption.Before {
			files[p.Path] = p
		}
		for _, p := range i.CodexAdoption.Links {
			links[p.Path] = p
		}
	}
	if err := w.version.Check(ctx, s.home, s.intentPath(o.ID)); err != nil {
		return nil, nil, err
	}
	return files, links, nil
}

func windowsCodexRetirementChangesShape(changes []lifecycleModeChange) bool {
	if len(changes) > 9 {
		return false
	}
	seen := map[string]bool{}
	for _, c := range changes {
		if seen[c.Path] || c.FromKind != "symlink" || c.ToKind != "retired" || c.BeforeLink == nil || c.BeforeDirectoryID != "" || c.CreatedDirectory != nil {
			return false
		}
		seen[c.Path] = true
	}
	return true
}

// Actual user-owned whole-file bytes may change. Every private version must
// still equal the selected current renderer or the same immutable old witness.
func (s *selected) windowsCodexControllerResourcesMatch(i intent, expected []resource) bool {
	if s.windowsCodexIntentShape(i) != nil || len(i.Resources) != len(expected) {
		return false
	}
	for n, r := range i.Resources {
		if r.Path != expected[n].Path || !s.windowsCodexSharedPath(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
			return false
		}
	}
	return true
}

func windowsCodexHistoricalProjectionMatches(i, witness intent) bool {
	if (i.Codex == nil) != (witness.Codex == nil) || (i.CodexProject == nil) != (witness.CodexProject == nil) {
		return false
	}
	if i.Codex != nil && (i.Codex.Spec != witness.Codex.Spec || !bytes.Equal(i.Codex.Document.ManagedJSON, witness.Codex.Document.ManagedJSON)) {
		return false
	}
	projects, oldProjects := codexIntentProjects(i.CodexProject), codexIntentProjects(witness.CodexProject)
	if len(projects) != len(oldProjects) {
		return false
	}
	for n, p := range projects {
		old := oldProjects[n]
		if p.Spec != old.Spec || !bytes.Equal(encode(p.Owned), encode(old.Owned)) {
			return false
		}
	}
	return true
}

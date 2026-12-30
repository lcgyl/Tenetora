package installunit

import (
	"bytes"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// DSH's original global unit is either its explicitly accepted loose skills
// fallback or one complete Cordis profile. Only the selected patch is authored;
// every bundle byte retains the private full-ID/DACL publication contract.
func (s *selected) windowsDSHHeaders(headers []resource, source sourceIdentity, modes *lifecycleModes, spec *dshSpec) bool {
	if !s.validDSHSpec(spec) {
		return false
	}
	if spec.Mode == "skills-only" {
		return modes != nil && s.windowsPrivateResourceHeaders(headers, source, modes)
	}
	return modes == nil && len(headers) == 17+2*len(tenetora.LifecycleSkills())+1 && s.dshResourceSet(headers, source, spec)
}

func windowsDSHAuthoredMode(mode uint32) bool { return mode == 0600 || mode == 0644 || mode == 0666 }
func (s *selected) windowsDSHProofProfile(p safeio.PublicationProof) bool {
	if !s.dshPatch(p.Path) {
		return p.Mode == 0600 && p.NativeProfile == ""
	}
	if p.NativeProfile == "" {
		return p.Mode == 0600
	}
	const prefix = "windows-file-access-v1-"
	return windowsDSHAuthoredMode(p.Mode) && strings.HasPrefix(p.NativeProfile, prefix) && hashPattern.MatchString(strings.TrimPrefix(p.NativeProfile, prefix))
}
func (s *selected) windowsDSHResolvedShape() error {
	if !dshUnitScope(s.options.Tool, s.options.Scope) || s.dsh == nil || !windowsLifecycleRequest(s.options) {
		return ErrUnsupported
	}
	spec := s.dshSpec()
	if !s.windowsDSHHeaders(s.resources, s.executionIdentity, s.lifecycle, &spec) {
		return ErrConflict
	}
	if spec.Mode == "skills-only" {
		if s.options.RequireFull || !s.options.AllowSkillsOnly || s.options.Mode == "copy" && !allLifecycleCopies(s.lifecycle) || s.options.Mode == "symlink" && s.options.Action == "update" && !windowsAllLinks(s.lifecycle) {
			return ErrUnsupported
		}
		return nil
	}
	expected, err := s.dshResources(s.executionIdentity, &spec)
	if err != nil || !sameResourceVersions(s.resources, expected) {
		return ErrConflict
	}
	for n, r := range s.resources {
		if !bytes.Equal(r.Content, expected[n].Content) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) windowsDSHIntentShape(i intent) error {
	if !dshUnitScope(s.options.Tool, s.options.Scope) || !windowsLifecycleRequest(s.options) || i.Revision == 0 || (i.Revision == 1) != (i.PreviousReceiptSHA256 == "") || !validSource(i.Source) || i.DSH == nil || i.Cursor != nil || i.Claude != nil || i.Codex != nil || i.CodexProject != nil || i.CodexAdoption != nil || i.ZCode != nil || !s.windowsDSHHeaders(i.Resources, i.Source, i.Lifecycle, &i.DSH.Spec) {
		return ErrUnsupported
	}
	if err := s.validateDSHIntent(i); err != nil {
		return err
	}
	if i.DSH.Spec.Mode == "native" {
		if len(i.ModeChanges) != 0 || i.DSH.Before != nil && !s.windowsDSHProofProfile(*i.DSH.Before) {
			return ErrConflict
		}
		return nil
	}
	if len(i.ModeChanges) > 0 && i.Revision == 1 || s.windowsModeChangesShape(i.ModeChanges, i.Lifecycle) != nil {
		return ErrConflict
	}
	return nil
}
func (s *selected) windowsDSHReceiptShape(r receipt) error {
	if !dshUnitScope(s.options.Tool, s.options.Scope) || !windowsLifecycleRequest(s.options) || r.Revision == 0 || !validSource(r.Source) || r.DSH == nil || r.Claude != nil || r.Codex != nil || r.CodexProject != nil || len(r.CodexProjects) != 0 || r.ZCode != nil {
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
	headers := make([]resource, 0, len(r.Resources))
	for _, p := range r.Resources {
		if !s.windowsDSHProofProfile(p) {
			return ErrConflict
		}
		headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
	}
	if !s.windowsDSHHeaders(headers, r.Source, r.Lifecycle, r.DSH) {
		return ErrConflict
	}
	return nil
}
func (s *selected) windowsDSHOperationShape(o operation) error {
	if !dshUnitScope(s.options.Tool, s.options.Scope) || !windowsLifecycleRequest(s.options) || o.Revision == 0 || !validSource(o.Source) || o.Proposal.DSH == nil || !s.validDSHSpec(o.Proposal.DSH) || o.Proposal.Claude != nil || o.Proposal.Codex != nil || o.Proposal.CodexProject != nil || len(o.Proposal.CodexProjects) != 0 || o.Proposal.ZCode != nil {
		return ErrUnsupported
	}
	var expected []resource
	var err error
	if o.Proposal.DSH.Mode == "skills-only" {
		if o.Proposal.Lifecycle == nil || len(o.LinkEntries) > 9 || len(o.ModeChanges) > 9 {
			return ErrConflict
		}
		expected = s.lifecycleRecordedResources(o.Source, o.Proposal.Lifecycle)
		changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
		for n := range changes {
			changes[n].CreatedDirectory = nil
		}
		if s.windowsModeChangesShape(o.ModeChanges, o.Proposal.Lifecycle) != nil || s.validateLifecycleChanges(&o, intent{Lifecycle: o.Proposal.Lifecycle, ModeChanges: changes}) != nil || allLifecycleCopies(o.Proposal.Lifecycle) && len(o.LinkEntries) != 0 {
			return ErrConflict
		}
	} else {
		if o.Proposal.Lifecycle != nil || len(o.LinkEntries) != 0 || len(o.ModeChanges) != 0 {
			return ErrConflict
		}
		expected, err = s.dshResources(o.Source, o.Proposal.DSH)
		if err != nil {
			return err
		}
	}
	if len(o.Entries) > len(expected) {
		return ErrConflict
	}
	desired, allowed := map[string]bool{}, map[string]bool{}
	for _, r := range expected {
		desired[r.Path], allowed[r.Path] = true, true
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
			return ErrConflict
		}
		for _, p := range prior.Resources {
			allowed[p.Path] = true
			priorProofs[p.Path] = p
		}
		for _, p := range prior.Links {
			priorLinks[p.Path] = p
		}
	}
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		if !allowed[p.Path] || seen[p.Path] || !s.windowsDSHProofProfile(p) {
			return ErrConflict
		}
		seen[p.Path] = true
		known := priorProofs[p.Path] == p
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
		if !desired[e.Path] || e.Retirement != nil {
			return ErrConflict
		}
		if e.Previous != nil && !s.dshPatch(e.Path) {
			if prior, ok := priorProofs[e.Path]; !ok || prior != *e.Previous {
				return ErrConflict
			}
		}
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil && (p.Path != e.Path || !s.windowsDSHProofProfile(*p)) {
				return ErrConflict
			}
		}
		if s.dshPatch(e.Path) && e.Current != nil {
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
			if old, ok := priorLinks[e.Path]; !ok || string(encode(old)) != string(encode(*e.Previous)) {
				return ErrConflict
			}
		}
	}
	return nil
}

// The selected controller or retained terminal supplies historical private
// versions. Only the actual patch whole-file hash may vary with user edits.
func (s *selected) dshControllerResourcesMatch(i intent, expected []resource) bool {
	if i.DSH == nil || s.validateDSHIntent(i) != nil || !s.windowsDSHHeaders(i.Resources, i.Source, i.Lifecycle, &i.DSH.Spec) || len(i.Resources) != len(expected) {
		return false
	}
	for n, r := range i.Resources {
		if r.Path != expected[n].Path || !s.dshPatch(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
			return false
		}
	}
	return true
}
func (s *selected) dshCurrentProjectionMatches(i intent) bool {
	if i.DSH == nil {
		return false
	}
	if i.DSH.Spec.Mode == "skills-only" {
		return len(i.DSH.ManagedJSON) == 0
	}
	expected, err := s.dshDesiredProjection()
	return err == nil && bytes.Equal(expected, i.DSH.ManagedJSON)
}
func dshHistoricalProjectionMatches(i, witness intent) bool {
	return i.DSH != nil && witness.DSH != nil && i.DSH.Spec == witness.DSH.Spec && bytes.Equal(i.DSH.ManagedJSON, witness.DSH.ManagedJSON)
}

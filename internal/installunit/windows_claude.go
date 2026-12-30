package installunit

import (
	"bytes"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func windowsClaudeRequest(o Options) bool {
	return claudeGlobal(o.Tool, o.Scope) && (o.Action == "install" || o.Action == "update") && (o.Mode == "copy" || o.Mode == "auto" || o.Mode == "symlink")
}
func (s *selected) claudeFallbackView() *selected {
	return s.marketplaceRecordView(nil, nil, nil)
}
func windowsClaudeMode(mode uint32) bool { return mode == 0600 || mode == 0644 || mode == 0666 }
func (s *selected) windowsClaudeProofProfile(p safeio.PublicationProof) bool {
	if !s.claudeDocument(p.Path) {
		return p.Mode == 0600 && p.NativeProfile == ""
	}
	if p.NativeProfile == "" {
		return p.Mode == 0600
	}
	const prefix = "windows-file-access-v1-"
	return windowsClaudeMode(p.Mode) && strings.HasPrefix(p.NativeProfile, prefix) && hashPattern.MatchString(strings.TrimPrefix(p.NativeProfile, prefix))
}
func (s *selected) windowsClaudeHeaders(headers []resource, source sourceIdentity, modes *lifecycleModes, spec *claudeSpec) bool {
	if !validSource(source) {
		return false
	}
	if spec == nil {
		return modes != nil && s.claudeFallbackView().windowsPrivateResourceHeaders(headers, source, modes)
	}
	if modes != nil || !s.validClaudeSpec(spec, source) || !s.claudeResourceSet(headers, source, spec) {
		return false
	}
	for _, r := range headers {
		if s.claudeDocument(r.Path) {
			if !windowsClaudeMode(r.Mode) {
				return false
			}
		} else if r.Mode != 0600 {
			return false
		}
	}
	return true
}
func (s *selected) windowsClaudeResolvedShape() error {
	if !windowsClaudeRequest(s.options) || s.claude == nil {
		return ErrUnsupported
	}
	if s.claude.mode == "skills-only" {
		if s.options.RequireFull || !s.windowsClaudeHeaders(s.resources, s.executionIdentity, s.lifecycle, nil) {
			return ErrConflict
		}
		if s.options.Mode == "copy" && !allLifecycleCopies(s.lifecycle) || s.options.Mode == "symlink" && s.options.Action == "update" && !windowsAllLinks(s.lifecycle) {
			return ErrUnsupported
		}
		return nil
	}
	if s.claude.mode != "native" || s.lifecycle != nil {
		return ErrUnsupported
	}
	spec := s.claudeSpec(s.executionIdentity, "pending")
	expected, err := s.claudeResources(s.executionIdentity, &spec)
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
func (s *selected) windowsClaudeIntentShape(i intent) error {
	if !windowsClaudeRequest(s.options) || i.Revision == 0 || (i.Revision == 1) != (i.PreviousReceiptSHA256 == "") || !validSource(i.Source) || i.Cursor != nil || i.DSH != nil || i.Codex != nil || i.CodexProject != nil || i.CodexAdoption != nil || i.ZCode != nil || i.Runtime != nil {
		return ErrUnsupported
	}
	if i.Claude == nil {
		view := s.claudeFallbackView()
		if !view.windowsClaudeHeaders(i.Resources, i.Source, i.Lifecycle, nil) || view.validateLifecycleIntent(i) != nil || view.windowsModeChangesShape(i.ModeChanges, i.Lifecycle) != nil || len(i.ModeChanges) > 0 && i.Revision == 1 {
			return ErrConflict
		}
		return nil
	}
	if len(i.ModeChanges) > 0 && i.Revision == 1 || !windowsMarketplaceRetirementChangesShape(i.ModeChanges) || !s.windowsClaudeHeaders(i.Resources, i.Source, i.Lifecycle, &i.Claude.Spec) || s.validateClaudeIntent(i) != nil {
		return ErrConflict
	}
	for _, d := range i.Claude.Documents {
		mode := uint32(0600)
		if d.Before != nil {
			if !s.windowsClaudeProofProfile(*d.Before) {
				return ErrConflict
			}
			mode = d.Before.Mode
		}
		for _, r := range i.Resources {
			if r.Path == d.Path && r.Mode != mode {
				return ErrConflict
			}
		}
	}
	return nil
}
func (s *selected) windowsClaudeReceiptShape(r receipt) error {
	if !windowsClaudeRequest(s.options) || r.Revision == 0 || !validSource(r.Source) || r.DSH != nil || r.Codex != nil || r.CodexProject != nil || len(r.CodexProjects) != 0 || r.ZCode != nil || r.Runtime != nil || r.CursorRetirement != nil {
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
		if !s.windowsClaudeProofProfile(p) {
			return ErrConflict
		}
		headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
	}
	if !s.windowsClaudeHeaders(headers, r.Source, r.Lifecycle, r.Claude) {
		return ErrConflict
	}
	return nil
}

// Schema admission does not authorize an entry. Prior exact proofs and the
// immutable intent still bind every native update, actual authored Before and
// retirement of the original loose fallback files.
func (s *selected) windowsClaudeOperationShape(o operation) error {
	if !windowsClaudeRequest(s.options) || o.Revision == 0 || !validSource(o.Source) || o.Proposal.DSH != nil || o.Proposal.Codex != nil || o.Proposal.CodexProject != nil || len(o.Proposal.CodexProjects) != 0 || o.Proposal.ZCode != nil || o.Proposal.Runtime != nil || o.Proposal.CursorRetirement != nil {
		return ErrUnsupported
	}
	view := s
	var expected []resource
	var err error
	if o.Proposal.Claude == nil {
		view = s.claudeFallbackView()
		if o.Proposal.Lifecycle == nil || len(o.LinkEntries) > 9 {
			return ErrConflict
		}
		expected = view.lifecycleRecordedResources(o.Source, o.Proposal.Lifecycle)
		changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
		for n := range changes {
			changes[n].CreatedDirectory = nil
		}
		if view.windowsModeChangesShape(o.ModeChanges, o.Proposal.Lifecycle) != nil || view.validateLifecycleChanges(&o, intent{Lifecycle: o.Proposal.Lifecycle, ModeChanges: changes}) != nil {
			return ErrConflict
		}
	} else {
		if o.Proposal.Lifecycle != nil || !windowsMarketplaceRetirementChangesShape(o.ModeChanges) || len(o.LinkEntries) != 0 {
			return ErrConflict
		}
		expected, err = s.claudeResources(o.Source, o.Proposal.Claude)
		if err != nil {
			return err
		}
	}
	desired, allowed := map[string]bool{}, map[string]bool{}
	for _, r := range expected {
		desired[r.Path] = true
		allowed[r.Path] = true
	}
	priorProofs := map[string]safeio.PublicationProof{}
	priorLinks := map[string]safeio.SymlinkProof{}
	if len(o.PreviousReceipt) == 0 {
		if o.Revision != 1 {
			return ErrConflict
		}
	} else {
		prior, err := view.decodeReceipt(o.PreviousReceipt)
		if err != nil {
			return err
		}
		if prior.Revision == ^uint64(0) || o.Revision != prior.Revision+1 {
			return ErrConflict
		}
		for _, p := range prior.Resources {
			priorProofs[p.Path] = p
			allowed[p.Path] = true
		}
		for _, p := range prior.Links {
			priorLinks[p.Path] = p
		}
	}
	if o.Proposal.Claude != nil && len(o.ModeChanges) > 0 {
		changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
		for n := range changes {
			changes[n].CreatedDirectory = nil
		}
		if view.validateLifecycleChanges(&o, intent{Source: o.Source, Claude: &claudeIntent{Spec: *o.Proposal.Claude}, ModeChanges: changes}) != nil {
			return ErrConflict
		}
	}
	if len(o.Entries) > len(expected)+len(priorProofs) || len(o.Proposal.Resources) > len(allowed) {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		if !allowed[p.Path] || seen[p.Path] || !s.windowsClaudeProofProfile(p) {
			return ErrConflict
		}
		seen[p.Path] = true
		known := priorProofs[p.Path] == p
		for _, e := range o.Entries {
			if desired[p.Path] && e.Path == p.Path && e.Current != nil && *e.Current == p {
				known = true
			}
		}
		if !known {
			return ErrConflict
		}
	}
	for _, e := range o.Entries {
		retiring := o.Proposal.Claude != nil && s.claudeLoosePath(e.Path) && e.Current == nil && e.Previous != nil
		if !desired[e.Path] && !retiring {
			return ErrConflict
		}
		if e.Retirement != nil && !retiring {
			return ErrConflict
		}
		if e.Previous != nil && !s.claudeDocument(e.Path) {
			if old, ok := priorProofs[e.Path]; !ok || old != *e.Previous {
				return ErrConflict
			}
		}
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil && (p.Path != e.Path || !s.windowsClaudeProofProfile(*p)) {
				return ErrConflict
			}
		}
		if s.claudeDocument(e.Path) && e.Current != nil {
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
			if prior, ok := priorLinks[e.Path]; !ok || string(encode(prior)) != string(encode(*e.Previous)) {
				return ErrConflict
			}
		}
	}
	return nil
}
func (s *selected) claudeControllerResourceVersionsMatch(i intent, expected []resource) bool {
	if i.Claude == nil {
		return s.claudeFallbackView().validateLifecycleIntent(i) == nil && sameResourceVersions(i.Resources, expected)
	}
	if s.validateClaudeIntent(i) != nil || !s.windowsClaudeHeaders(i.Resources, i.Source, i.Lifecycle, &i.Claude.Spec) || len(i.Resources) != len(expected) {
		return false
	}
	for n, r := range i.Resources {
		if r.Path != expected[n].Path || !s.claudeDocument(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
			return false
		}
	}
	return true
}

func windowsClaudeHistoricalProjectionMatches(i, witness intent) bool {
	if (i.Claude == nil) != (witness.Claude == nil) {
		return false
	}
	if i.Claude == nil {
		return true
	}
	if i.Claude.Spec != witness.Claude.Spec || len(i.Claude.Documents) != len(witness.Claude.Documents) {
		return false
	}
	old := map[string]claudeDocumentIntent{}
	for _, d := range witness.Claude.Documents {
		old[d.Kind] = d
	}
	for _, d := range i.Claude.Documents {
		prior, ok := old[d.Kind]
		if !ok || d.Path != prior.Path || !bytes.Equal(d.ManagedJSON, prior.ManagedJSON) {
			return false
		}
		delete(old, d.Kind)
	}
	return len(old) == 0
}

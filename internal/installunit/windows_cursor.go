package installunit

import (
	"bytes"
	"context"
	"path"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Cursor keeps its original complete runtime adapter: 18 private lifecycle
// files and one shared hooks document. Only that exact document may carry an
// authored native access profile. Schema admission grants no file authority.
func (s *selected) windowsCursorPaths(source sourceIdentity, modes *lifecycleModes) (map[string]bool, error) {
	paths, err := s.lifecyclePaths(source, modes)
	if err != nil {
		return nil, err
	}
	paths[path.Join(s.binding.Target, "hooks.json")] = true
	return paths, nil
}
func (s *selected) windowsCursorHeaders(headers []resource, source sourceIdentity, modes *lifecycleModes) bool {
	paths, err := s.windowsCursorPaths(source, modes)
	if err != nil || len(headers) != 2*len(tenetora.LifecycleSkills())+1 || len(paths) != len(headers) {
		return false
	}
	seen := map[string]bool{}
	for _, r := range headers {
		if !paths[r.Path] || seen[r.Path] || !hashPattern.MatchString(r.SHA256) {
			return false
		}
		if s.cursorHooks(r.Path) {
			if !windowsCursorMode(r.Mode) {
				return false
			}
		} else if r.Mode != 0600 {
			return false
		}
		seen[r.Path] = true
	}
	return true
}
func (s *selected) windowsCursorRolePaths(source sourceIdentity, modes *lifecycleModes, role *runtimeRoleRecord) (map[string]bool, error) {
	if runtimeRecordShadow(role) {
		return s.lifecyclePaths(source, modes)
	}
	return s.windowsCursorPaths(source, modes)
}
func (s *selected) windowsCursorRoleHeaders(headers []resource, source sourceIdentity, modes *lifecycleModes, role *runtimeRoleRecord) bool {
	if runtimeRecordShadow(role) {
		return s.windowsPrivateResourceHeaders(headers, source, modes)
	}
	return s.windowsCursorHeaders(headers, source, modes)
}
func windowsCursorMode(mode uint32) bool { return mode == 0600 || mode == 0644 || mode == 0666 }
func (s *selected) windowsCursorProofProfile(p safeio.PublicationProof) bool {
	if !s.cursorHooks(p.Path) {
		return p.Mode == 0600 && p.NativeProfile == ""
	}
	if p.NativeProfile == "" {
		return p.Mode == 0600
	}
	const prefix = "windows-file-access-v1-"
	return windowsCursorMode(p.Mode) && strings.HasPrefix(p.NativeProfile, prefix) && hashPattern.MatchString(strings.TrimPrefix(p.NativeProfile, prefix))
}
func (s *selected) windowsCursorResolvedShape() error {
	if !windowsLifecycleRequest(s.options) || !s.windowsCursorRoleHeaders(s.resources, s.executionIdentity, s.lifecycle, s.runtimeRecord()) {
		return ErrUnsupported
	}
	if s.options.Mode == "copy" && !allLifecycleCopies(s.lifecycle) || s.options.Mode == "symlink" && s.options.Action == "update" && !windowsAllLinks(s.lifecycle) {
		return ErrUnsupported
	}
	expected, err := cursorintegration.ExpectedHooks(s.options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil {
		return err
	}
	for _, r := range s.resources {
		if s.cursorHooks(r.Path) && (r.Mode != 0600 || r.SHA256 != digest(expected) || !bytes.Equal(r.Content, expected)) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) windowsCursorIntentShape(i intent) error {
	shadow := runtimeRecordShadow(i.Runtime)
	if !windowsLifecycleRequest(s.options) || i.Revision == 0 || (i.Revision == 1) != (i.PreviousReceiptSHA256 == "") || !validSource(i.Source) || i.Lifecycle == nil || !shadow && i.Cursor == nil || i.Claude != nil || i.Codex != nil || i.CodexProject != nil || i.CodexAdoption != nil || i.DSH != nil || i.ZCode != nil || len(i.ModeChanges) > 9 || !s.windowsCursorRoleHeaders(i.Resources, i.Source, i.Lifecycle, i.Runtime) {
		return ErrUnsupported
	}
	if len(i.ModeChanges) > 0 && i.Revision == 1 || s.windowsModeChangesShape(i.ModeChanges, i.Lifecycle) != nil || s.validateCursorIntent(i) != nil {
		return ErrConflict
	}
	if i.Cursor != nil && i.Cursor.Before != nil && !s.windowsCursorProofProfile(*i.Cursor.Before) {
		return ErrConflict
	}
	return nil
}
func (s *selected) windowsCursorReceiptShape(r receipt) error {
	if !windowsLifecycleRequest(s.options) || r.Revision == 0 || !validSource(r.Source) || r.Lifecycle == nil || r.Claude != nil || r.Codex != nil || r.CodexProject != nil || len(r.CodexProjects) != 0 || r.DSH != nil || r.ZCode != nil {
		return ErrUnsupported
	}
	links := 0
	for _, item := range r.Lifecycle.Skills {
		if item.Kind == "symlink" {
			links++
		}
	}
	if len(r.Links) != links {
		return ErrConflict
	}
	headers := make([]resource, 0, len(r.Resources))
	for _, p := range r.Resources {
		if !s.windowsCursorProofProfile(p) {
			return ErrConflict
		}
		headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
	}
	if !s.windowsCursorRoleHeaders(headers, r.Source, r.Lifecycle, r.Runtime) {
		return ErrConflict
	}
	if p := r.CursorRetirement; p != nil {
		if !runtimeRecordShadow(r.Runtime) || !s.cursorHooks(p.Path) || !s.windowsCursorProofProfile(*p) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) windowsCursorOperationShape(o operation) error {
	if !windowsLifecycleRequest(s.options) || o.Revision == 0 || !validSource(o.Source) || o.Proposal.Lifecycle == nil || o.Proposal.Claude != nil || o.Proposal.Codex != nil || o.Proposal.CodexProject != nil || len(o.Proposal.CodexProjects) != 0 || o.Proposal.DSH != nil || o.Proposal.ZCode != nil || len(o.Entries) > 19 || len(o.LinkEntries) > 9 || len(o.ModeChanges) > 9 {
		return ErrUnsupported
	}
	desired, err := s.windowsCursorRolePaths(o.Source, o.Proposal.Lifecycle, o.Proposal.Runtime)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for name := range desired {
		allowed[name] = true
	}
	priorProofs := map[string]safeio.PublicationProof{}
	priorLinks := map[string]safeio.SymlinkProof{}
	retiring := false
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
		retiring = runtimeRecordShadow(o.Proposal.Runtime) && !runtimeRecordShadow(prior.Runtime)

		for _, p := range prior.Resources {
			allowed[p.Path] = true
			priorProofs[p.Path] = p
		}
		for _, p := range prior.Links {
			priorLinks[p.Path] = p
		}
	}
	if p := o.Proposal.CursorRetirement; p != nil {
		if !retiring || !s.cursorHooks(p.Path) || !s.windowsCursorProofProfile(*p) {
			return ErrConflict
		}
		matched := 0
		for _, e := range o.Entries {
			if e.Current != nil && *e.Current == *p {
				matched++
			}
		}
		if matched != 1 {
			return ErrConflict
		}
	}
	changes := append([]lifecycleModeChange(nil), o.ModeChanges...)
	for n := range changes {
		changes[n].CreatedDirectory = nil
	}
	if s.windowsModeChangesShape(o.ModeChanges, o.Proposal.Lifecycle) != nil || s.validateLifecycleChanges(&o, intent{Lifecycle: o.Proposal.Lifecycle, ModeChanges: changes}) != nil {
		return ErrConflict
	}
	if allLifecycleCopies(o.Proposal.Lifecycle) && len(o.LinkEntries) != 0 {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		if !allowed[p.Path] || seen[p.Path] || !s.windowsCursorProofProfile(p) || runtimeRecordShadow(o.Proposal.Runtime) && s.cursorHooks(p.Path) {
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
		if (!desired[e.Path] && !(retiring && s.cursorHooks(e.Path))) || e.Retirement != nil {
			return ErrConflict
		}
		if e.Previous != nil && !s.cursorHooks(e.Path) {
			old, ok := priorProofs[e.Path]
			if !ok || old != *e.Previous {
				return ErrConflict
			}
		}
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil && (p.Path != e.Path || !s.windowsCursorProofProfile(*p)) {
				return ErrConflict
			}
		}
		if retiring && s.cursorHooks(e.Path) {
			if e.Previous == nil {
				return ErrConflict
			}
			if e.Current != nil && (o.Proposal.CursorRetirement == nil || *o.Proposal.CursorRetirement != *e.Current) {
				return ErrConflict
			}
		}
		if s.cursorHooks(e.Path) && e.Current != nil {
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
			old, ok := priorLinks[e.Path]
			if !ok || string(encode(old)) != string(encode(*e.Previous)) {
				return ErrConflict
			}
		}
	}
	return nil
}

// Shared-file bytes and mode are selected for the actual pending transaction;
// compare every private version here. Callers separately authenticate the
// managed projection against a current renderer or immutable terminal witness.
func (s *selected) cursorControllerResourcesMatch(i intent, expected []resource) bool {
	if s.validateCursorIntent(i) != nil || !s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle) || len(i.Resources) != len(expected) {
		return false
	}
	for n, r := range i.Resources {
		if r.Path != expected[n].Path || !s.cursorHooks(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
			return false
		}
	}
	return true
}
func (s *selected) controllerHistoricalResourcesMatch(i, witness intent) bool {
	if runtime.GOOS == "windows" && claudeGlobal(s.options.Tool, s.options.Scope) && !windowsClaudeHistoricalProjectionMatches(i, witness) {
		return false
	}
	if runtime.GOOS == "windows" && s.options.Tool == "codex" && !windowsCodexHistoricalProjectionMatches(i, witness) {
		return false
	}
	if s.dsh != nil && !dshHistoricalProjectionMatches(i, witness) {
		return false
	}
	if s.options.Tool == "cursor" && !runtimeRecordShadow(i.Runtime) && (i.Cursor == nil || witness.Cursor == nil || !bytes.Equal(i.Cursor.ManagedJSON, witness.Cursor.ManagedJSON)) {
		return false
	}
	return s.controllerResourcesMatch(i, witness.Resources)
}

// Private lifecycle revisions keep their explicit update gate. Cursor's
// original shared writer may refresh an already authenticated install after
// ordinary user JSON edits; its actual Before/projection remain conditional.
func windowsOwnedRevisionRequest(o Options) bool {
	return windowsLifecycleRequest(o) && (o.Action == "update" || o.Tool == "cursor" || claudeGlobal(o.Tool, o.Scope) || dshUnitScope(o.Tool, o.Scope) || codexGlobal(o.Tool, o.Scope) || codexProject(o) || zcodeGlobal(o.Tool, o.Scope))
}

// SelectMetadata selects from the Store's original pinned root; its root and
// named ancestor checks use the native full identity. A fresh pathname cannot
// replace that original, even if Go's classic FileInfo identity collides.
func checkWindowsStoreRoot(ctx context.Context, store *safeio.Store, expectedID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if store == nil {
		return safeio.ErrChanged
	}
	selected, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return err
	}
	defer selected.Close()
	facts, err := selected.Facts()
	if err != nil {
		return err
	}
	if facts.Kind != "directory" || facts.NativeID != expectedID {
		return safeio.ErrChanged
	}
	return selected.CheckDirectory(ctx, store, ".")
}

package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// A global profile has one skills owner and one bounded document descriptor per
// installed project. A request for B retains A's native ownership and actual
// file; it does not silently republish A merely to update the shared profile.
type codexOtherProject struct {
	spec     codexProjectSpec
	owned    *codexintegration.ProjectOwnership
	document *codexDocumentInput
	store    *safeio.Store
	root     *safeio.MetadataVersion
}

func (p *codexOtherProject) close() {
	if p == nil {
		return
	}
	if p.document != nil && p.document.version != nil {
		_ = p.document.version.Close()
	}
	if p.root != nil {
		_ = p.root.Close()
	}
	if p.store != nil {
		_ = p.store.Close()
	}
}
func codexCanonicalGlobal(o Options) bool {
	return codexGlobal(o.Tool, o.Scope) && codexProject(o) && o.codexOldProfile == nil
}
func (s *selected) codexAllProjectSpecs(primary *codexProjectSpec, others []codexProjectSpec) []codexProjectSpec {
	values := append([]codexProjectSpec{}, others...)
	if primary != nil {
		values = append(values, *primary)
	}
	slices.SortFunc(values, func(a, b codexProjectSpec) int { return strings.Compare(a.Path, b.Path) })
	return values
}
func (s *selected) codexRecordedProjectRoot(spec codexProjectSpec) string {
	if spec.ProjectRoot != "" {
		return spec.ProjectRoot
	}
	return filepath.Dir(filepath.Dir(filepath.Join(s.target.Path(), filepath.FromSlash(spec.Path))))
}
func (s *selected) validCodexRecordedProject(spec codexProjectSpec) bool {
	root := s.codexRecordedProjectRoot(spec)
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !nativeIDPattern.MatchString(spec.ProjectID) || !hashPattern.MatchString(spec.Fingerprint) {
		return false
	}
	return spec.Path == s.projectRelative(filepath.Join(root, ".codex/hooks.json")) && (spec.Mode == "project-fallback" || spec.Mode == "off")
}
func (s *selected) seedCodexProfileProjects(ctx context.Context) error {
	if !codexCanonicalGlobal(s.options) {
		return nil
	}
	w, err := readWire(ctx, s.home, s.currentPath)
	var hint receipt
	if errors.Is(err, safeio.ErrFixedPending) {
		op, e := readWire(ctx, s.home, s.operationPath)
		if e != nil {
			return e
		}
		defer op.close()
		var candidate operation
		if !op.present || json.Unmarshal(op.raw, &candidate) != nil || candidate.Binding != s.binding {
			return ErrConflict
		}
		hint = candidate.Proposal
	} else {
		if err != nil {
			return err
		}
		defer w.close()
		if !w.present {
			return nil
		}
		if json.Unmarshal(w.raw, &hint) != nil || hint.Binding != s.binding {
			return ErrConflict
		}
	}

	seen := map[string]bool{}
	for _, spec := range s.codexAllProjectSpecs(hint.CodexProject, hint.CodexProjects) {
		root := s.codexRecordedProjectRoot(spec)
		if !s.validCodexRecordedProject(spec) || seen[root] {
			return ErrConflict
		}
		seen[root] = true
		if root == codexDescriptorRoot(s.options) {
			previous := spec
			s.codexProject.previousSpec = &previous
			continue
		}
		store, err := safeio.Open(root)
		if err != nil {
			return err
		}
		meta, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
		if err != nil {
			store.Close()
			return err
		}
		facts, err := meta.Facts()
		if err != nil || facts.NativeID != spec.ProjectID {
			meta.Close()
			store.Close()
			return ErrConflict
		}
		s.codexProject.others = append(s.codexProject.others, &codexOtherProject{spec: spec, store: store, root: meta})
	}
	return nil
}
func (s *selected) codexOtherDocument(name string) bool {
	if s.codexProject == nil {
		return false
	}
	for _, p := range s.codexProject.others {
		if p.spec.Path == name {
			return true
		}
	}
	return false
}
func (s *selected) codexReadonlyProject(name string) bool {
	return codexCanonicalGlobal(s.options) && s.codexOtherDocument(name)
}
func codexIntentProjects(i *codexProjectIntent) []*codexProjectIntent {
	if i == nil {
		return nil
	}
	v := []*codexProjectIntent{i}
	return append(v, i.Others...)
}
func (s *selected) profileRecordResources(headers []resource, source sourceIdentity, modes *lifecycleModes, native *codexSpec, primary *codexProjectSpec, others []codexProjectSpec) bool {
	if native != nil {
		if modes != nil {
			return false
		}
		return s.codexNativeProjectResourceSet(headers, source, native, primary, others)
	}
	clone := *s
	clone.resources = nil
	for _, spec := range s.codexAllProjectSpecs(primary, others) {
		if !s.validCodexRecordedProject(spec) {
			return false
		}
		clone.resources = append(clone.resources, resource{Path: spec.Path})
	}
	return clone.lifecycleResourceHeaders(headers, source, modes)
}
func (s *selected) observeCodexOtherProjects(ctx context.Context, current receipt, prior *codexProjectIntent) error {
	if !codexCanonicalGlobal(s.options) {
		return nil
	}
	priorByRoot := map[string]*codexProjectIntent{}
	for _, p := range codexIntentProjects(prior) {
		priorByRoot[s.codexRecordedProjectRoot(p.Spec)] = p
	}
	for _, other := range s.codexProject.others {
		old := priorByRoot[s.codexRecordedProjectRoot(other.spec)]
		if old == nil {
			return ErrConflict
		}
		other.owned = old.Owned
		store := other.store
		meta := other.root
		if store == nil || meta == nil {
			return ErrConflict
		}
		if err := meta.CheckDirectory(ctx, store, "."); err != nil {
			return err
		}
		facts, err := meta.Facts()
		if err != nil || facts.NativeID != other.spec.ProjectID {
			return ErrConflict
		}
		d := &codexDocumentInput{name: other.spec.Path}
		other.document = d
		raw, version, err := s.target.SelectInput(ctx, d.name, maxFileBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		d.raw, d.merged, d.version = raw, bytes.Clone(raw), version
		vf, err := version.Facts()
		if err != nil {
			return err
		}
		d.mode = uint32(vf.Mode.Perm())
		foreign, err := codexintegration.MergeProject(raw, nil, old.Owned)
		if err != nil {
			return err
		}
		d.foreign = digest(foreign.JSON)
		if old.Spec.Mode == "off" {
			wanted, err := s.codexProjectExpected(current.Source)
			if err != nil {
				return err
			}
			if _, err := codexintegration.MergeProject(raw, wanted, nil); err != nil {
				return err
			}
		}
		for n := range s.resources {
			if s.resources[n].Path == d.name {
				s.resources[n] = resource{Path: d.name, SHA256: digest(raw), Mode: d.mode, Content: bytes.Clone(raw)}
			}
		}
	}
	return nil
}
func (s *selected) anchorCodexOtherProjects(ctx context.Context) ([]*codexProjectIntent, error) {
	var out []*codexProjectIntent
	for _, p := range s.codexProject.others {
		d := p.document
		if d == nil || d.version == nil {
			return nil, ErrConflict
		}
		if err := p.root.CheckDirectory(ctx, p.store, "."); err != nil {
			return nil, err
		}
		proof, err := s.target.AnchorInput(ctx, d.name, digest(d.raw), fs.FileMode(d.mode), d.version)
		if err != nil {
			return nil, err
		}
		d.before = &proof
		out = append(out, &codexProjectIntent{Spec: p.spec, Before: d.before, Owned: p.owned, PreviousOwned: p.owned, ForeignSHA256: d.foreign})
	}
	return out, nil
}
func (s *selected) verifyCodexOtherProjectSpecs(ctx context.Context, r receipt, primary *codexProjectIntent) error {
	specs := s.codexAllProjectSpecs(r.CodexProject, r.CodexProjects)
	docs := codexIntentProjects(primary)
	if len(specs) != len(docs) {
		return ErrConflict
	}
	byPath := map[string]*codexProjectIntent{}
	for _, d := range docs {
		if byPath[d.Spec.Path] != nil {
			return ErrConflict
		}
		byPath[d.Spec.Path] = d
	}
	for _, spec := range specs {
		p := byPath[spec.Path]
		if p == nil || p.Spec != spec {
			return ErrConflict
		}
		rootPath := s.codexRecordedProjectRoot(spec)
		store, err := safeio.Open(rootPath)
		if err != nil {
			return err
		}
		meta, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
		if err != nil {
			store.Close()
			return err
		}
		facts, err := meta.Facts()
		if err != nil || facts.NativeID != spec.ProjectID {
			meta.Close()
			store.Close()
			return ErrConflict
		}
		raw, v, err := s.target.SelectInput(ctx, spec.Path, maxFileBytes, safeio.InputAuthored)
		if err != nil {
			meta.Close()
			store.Close()
			return err
		}
		if spec.Mode == "off" {
			wanted, e := s.codexProjectExpected(r.Source)
			if e != nil {
				err = e
			} else {
				_, err = codexintegration.MergeProject(raw, wanted, nil)
			}
		} else {
			_, err = codexintegration.MergeProject(raw, nil, p.Owned)
		}
		err = errors.Join(err, v.Check(ctx, s.target, spec.Path), meta.CheckDirectory(ctx, store, "."))
		v.Close()
		meta.Close()
		store.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
func (s *selected) codexProjectDocumentBefore(i intent, name string) (*safeio.PublicationProof, bool) {
	for _, p := range codexIntentProjects(i.CodexProject) {
		if p.Spec.Path == name {
			return p.Before, true
		}
	}
	return nil, false
}
func (s *selected) codexProjectProofsForOthers(i *codexProjectIntent) []safeio.PublicationProof {
	var out []safeio.PublicationProof
	for _, p := range i.Others {
		if p.Before != nil {
			out = append(out, *p.Before)
		}
	}
	return out
}
func (s *selected) codexProfileRoot() string {
	return filepath.VolumeName(s.options.TargetRoot) + string(filepath.Separator)
}
func (s *selected) canonicalProjectResourcePaths(specs []codexProjectSpec) []string {
	var paths []string
	for _, spec := range specs {
		paths = append(paths, path.Clean(spec.Path))
	}
	return paths
}

func projectOtherSpecs(i *codexProjectIntent) []codexProjectSpec {
	var out []codexProjectSpec
	if i != nil {
		for _, p := range i.Others {
			out = append(out, p.Spec)
		}
	}
	return out
}

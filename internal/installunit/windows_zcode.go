package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// ZCode retains its original22-file native unit:20 private versioned package
// files and exactly two authored SDK documents. Shape grants no ownership.
func (s *selected) windowsZcodeHeaders(headers []resource, source sourceIdentity, spec *zcodeSpec) bool {
	if !s.zcodeResourceSet(headers, source, spec) || len(headers) != 22 {
		return false
	}
	for _, r := range headers {
		if s.zcodeDocument(r.Path) {
			if !windowsZcodeAuthoredMode(r.Mode) {
				return false
			}
		} else if r.Mode != 0600 {
			return false
		}
	}
	return true
}
func windowsZcodeAuthoredMode(mode uint32) bool { return mode == 0600 || mode == 0644 || mode == 0666 }
func (s *selected) windowsZcodeProofProfile(p safeio.PublicationProof) bool {
	if !s.zcodeDocument(p.Path) {
		return p.Mode == 0600 && p.NativeProfile == ""
	}
	if p.NativeProfile == "" {
		return p.Mode == 0600
	}
	const prefix = "windows-file-access-v1-"
	return windowsZcodeAuthoredMode(p.Mode) && strings.HasPrefix(p.NativeProfile, prefix) && hashPattern.MatchString(strings.TrimPrefix(p.NativeProfile, prefix))
}
func (s *selected) windowsZcodeResolvedShape() error {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) || s.zcode == nil || !windowsLifecycleRequest(s.options) || s.lifecycle != nil {
		return ErrUnsupported
	}
	spec, err := s.zcodeSpec(s.executionIdentity)
	if err != nil {
		return err
	}
	if !s.windowsZcodeHeaders(s.resources, s.executionIdentity, &spec) {
		return ErrConflict
	}
	expected, err := s.zcodeResources(s.executionIdentity, &spec)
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
func (s *selected) windowsZcodeIntentShape(i intent) error {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) || !windowsLifecycleRequest(s.options) || i.Revision == 0 || (i.Revision == 1) != (i.PreviousReceiptSHA256 == "") || !validSource(i.Source) || i.ZCode == nil || i.Cursor != nil || i.Claude != nil || i.Codex != nil || i.CodexProject != nil || i.CodexAdoption != nil || i.DSH != nil || i.Lifecycle != nil || len(i.ModeChanges) != 0 || !s.windowsZcodeHeaders(i.Resources, i.Source, &i.ZCode.Spec) {
		return ErrUnsupported
	}
	if err := s.validateZcodeIntent(i); err != nil {
		return err
	}
	for _, d := range i.ZCode.Documents {
		if d.Before != nil && !s.windowsZcodeProofProfile(*d.Before) {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) windowsZcodeReceiptShape(r receipt) error {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) || !windowsLifecycleRequest(s.options) || r.Revision == 0 || !validSource(r.Source) || r.ZCode == nil || r.Claude != nil || r.Codex != nil || r.CodexProject != nil || len(r.CodexProjects) != 0 || r.DSH != nil || r.Lifecycle != nil || len(r.Links) != 0 {
		return ErrUnsupported
	}
	headers := make([]resource, 0, len(r.Resources))
	for _, p := range r.Resources {
		if !s.windowsZcodeProofProfile(p) {
			return ErrConflict
		}
		headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
	}
	if !s.windowsZcodeHeaders(headers, r.Source, r.ZCode) {
		return ErrConflict
	}
	return nil
}
func (s *selected) windowsZcodeOperationShape(o operation) error {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) || !windowsLifecycleRequest(s.options) || o.Revision == 0 || !validSource(o.Source) || o.Proposal.ZCode == nil || o.Proposal.Claude != nil || o.Proposal.Codex != nil || o.Proposal.CodexProject != nil || len(o.Proposal.CodexProjects) != 0 || o.Proposal.DSH != nil || o.Proposal.Lifecycle != nil || len(o.LinkEntries) != 0 || len(o.ModeChanges) != 0 || len(o.Entries) > 22 {
		return ErrUnsupported
	}
	expected, err := s.zcodeResources(o.Source, o.Proposal.ZCode)
	if err != nil {
		return err
	}
	desired, allowed := map[string]bool{}, map[string]bool{}
	for _, r := range expected {
		desired[r.Path] = true
		allowed[r.Path] = true
	}
	priorProofs := map[string]safeio.PublicationProof{}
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
	}
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		if !allowed[p.Path] || seen[p.Path] || !s.windowsZcodeProofProfile(p) {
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
		if e.Previous != nil && !s.zcodeDocument(e.Path) {
			if p, ok := priorProofs[e.Path]; !ok || p != *e.Previous {
				return ErrConflict
			}
		}
		for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
			if p != nil && (p.Path != e.Path || !s.windowsZcodeProofProfile(*p)) {
				return ErrConflict
			}
		}
		if s.zcodeDocument(e.Path) && e.Current != nil {
			if e.Previous == nil {
				if e.Current.Mode != 0600 || e.Current.NativeProfile != "" {
					return ErrConflict
				}
			} else if e.Current.Mode != e.Previous.Mode || e.Current.NativeProfile != e.Previous.NativeProfile {
				return ErrConflict
			}
		}
	}
	return nil
}
func (s *selected) zcodeControllerResourceVersionsMatch(i intent, expected []resource) bool {
	if i.ZCode == nil || s.validateZcodeIntent(i) != nil || len(i.Resources) != len(expected) {
		return false
	}
	for n, r := range i.Resources {
		if r.Path != expected[n].Path || !s.zcodeDocument(r.Path) && (r.SHA256 != expected[n].SHA256 || r.Mode != expected[n].Mode) {
			return false
		}
	}
	return true
}
func (s *selected) zcodeReadCapturedDocument(ctx context.Context, p safeio.PublicationProof) ([]byte, *safeio.InputVersion, error) {
	raw, input, err := s.target.SelectPublicationAnchorInput(ctx, p, s.resourceLimit(p.Path))
	if err != nil {
		return nil, nil, err
	}
	if err := input.Check(ctx, s.target, p.Anchor); err != nil {
		input.Close()
		return nil, nil, err
	}
	return raw, input, nil
}

// Existing empty cache containers are still private package namespaces. Pin
// each real directory with the private purpose before accepting its emptiness.
func (s *selected) requireEmptyZcodeNativeTree(ctx context.Context, relative string) error {
	if runtime.GOOS != "windows" {
		return s.requireEmptyNativeTree(ctx, relative)
	}
	count := 0
	var walk func(string, bool) error
	walk = func(name string, allowAbsent bool) error {
		count++
		if count > 256 {
			return ErrConflict
		}
		meta, err := s.target.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if allowAbsent && recoveryInputMissing(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer meta.Close()
		facts, err := meta.Facts()
		if err != nil || !privateFactsMatch(facts, "directory", 0700) {
			return errors.Join(ErrConflict, err)
		}
		entries, err := s.target.ReadDirBounded(ctx, name, 256-count)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 {
				return ErrConflict
			}
			if err := walk(path.Join(name, entry.Name()), false); err != nil {
				return err
			}
		}
		return meta.CheckDirectory(ctx, s.target, name)
	}
	return walk(relative, true)
}

func (s *selected) verifyWindowsZcodeInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.ZCode == nil {
		return nil
	}
	relative := r.ZCode.CacheRoot
	allowed := map[string]bool{}
	directories := map[string]bool{relative: true}
	for _, p := range append(append([]safeio.PublicationProof{}, r.Resources...), extras...) {
		if !strings.HasPrefix(p.Path, relative+"/") {
			continue
		}
		for _, name := range []string{p.Path, p.Anchor, p.Temporary} {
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
	var walk func(string) error
	walk = func(name string) error {
		count++
		if count > 512 || !directories[name] {
			return ErrConflict
		}
		meta, err := s.target.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if err != nil {
			return err
		}
		defer meta.Close()
		facts, err := meta.Facts()
		if err != nil || !privateFactsMatch(facts, "directory", 0700) {
			return errors.Join(ErrConflict, err)
		}
		entries, err := s.target.ReadDirBounded(ctx, name, 512)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			key := path.Join(name, entry.Name())
			if entry.IsDir() {
				if err := walk(key); err != nil {
					return err
				}
			} else {
				count++
				if count > 512 || !entry.Type().IsRegular() || !allowed[key] {
					return ErrConflict
				}
				file, err := s.target.SelectMetadata(ctx, key, safeio.MetadataPrivateOwned)
				if err != nil {
					return err
				}
				f, err := file.Facts()
				checked := file.Check(ctx, s.target, key)
				file.Close()
				if err != nil || checked != nil || !privateFactsMatch(f, "file", 0600) {
					return errors.Join(ErrConflict, err, checked)
				}
			}
		}
		return meta.CheckDirectory(ctx, s.target, name)
	}
	return walk(relative)
}

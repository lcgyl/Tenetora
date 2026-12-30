package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type lifecycleSkillMode struct{ Path, Kind, Backing string }
type lifecycleModes struct {
	Generation string               `json:"generation,omitempty"`
	Skills     []lifecycleSkillMode `json:"skills"`
}
type lifecycleLinkEntry struct {
	Path              string
	Previous, Current *safeio.SymlinkProof
}

func (s *selected) lifecycleBase() string {
	if s.codexProject != nil {
		if s.codexProject.spec.LegacySkillBase != "" {
			return s.codexProject.spec.LegacySkillBase
		}
		return path.Join(s.binding.Target, "skills")
	}
	if supportedLifecycleScope(s.options.Tool, s.options.Scope) {
		return s.binding.Target
	}
	if runtimeAdapter(s.options.Tool) {
		return path.Join(s.binding.Target, "skills")
	}
	if s.codex != nil && s.codex.mode == "skills-only" || s.claude != nil && s.claude.mode == "skills-only" {
		return path.Join(s.binding.Target, "skills")
	}
	if s.dsh != nil && s.dsh.mode == "skills-only" {
		return s.binding.Target
	}
	return ""
}
func (s *selected) modeSourceRoot(source sourceIdentity) string {
	return path.Join(s.binding.Target, ".tenetora-go", s.binding.UnitID, "sources", digest(encode(source)), "skills")
}
func (s *selected) modeSourceRootFor(source sourceIdentity, spec *lifecycleModes) string {
	root := s.modeSourceRoot(source)
	if spec != nil && spec.Generation != "" {
		root = path.Join(path.Dir(path.Dir(root)), digest(encode(source))+"-"+spec.Generation, "skills")
	}
	return root
}
func lifecycleSourceNameValid(value string) bool {
	return hashPattern.MatchString(value) || len(value) == 97 && value[64] == '-' && hashPattern.MatchString(value[:64]) && idPattern.MatchString(value[65:])
}
func (s *selected) observeLifecycleGeneration(current receipt) error {
	if s.lifecycle == nil || allLifecycleCopies(s.lifecycle) {
		return nil
	}
	generation := ""
	if current.Revision > 0 && current.Source == s.sourceIdentity() {
		if len(current.Links) > 0 && current.Lifecycle != nil {
			generation = current.Lifecycle.Generation
		} else {
			generation = current.TransactionID
		}
	}
	oldRoots := map[string]string{}
	s.lifecycle.Generation = generation
	for n := range s.lifecycle.Skills {
		item := &s.lifecycle.Skills[n]
		if item.Kind == "symlink" {
			next := path.Join(s.modeSourceRootFor(s.sourceIdentity(), s.lifecycle), path.Base(item.Path))
			oldRoots[item.Backing] = next
			item.Backing = next
		}
	}
	for n := range s.resources {
		for from, to := range oldRoots {
			if strings.HasPrefix(s.resources[n].Path, from+"/") {
				s.resources[n].Path = to + strings.TrimPrefix(s.resources[n].Path, from)
				break
			}
		}
	}
	slices.SortFunc(s.resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return nil
}
func (s *selected) applyLifecycleModes(ctx context.Context, resources []resource, source sourceIdentity) ([]resource, error) {
	base := s.lifecycleBase()
	if base == "" || s.codexCanonicalNative() {
		s.lifecycle = nil
		return resources, nil
	}
	spec := &lifecycleModes{Skills: []lifecycleSkillMode{}}
	replacement := map[string]string{}
	for _, name := range tenetora.LifecycleSkills() {
		destination := path.Join(base, name)
		kind := s.options.Mode
		if kind == "auto" {
			kind = "symlink"
			if runtime.GOOS == "windows" {
				kind = "copy"
			}
			if mode, err := s.target.EntryMode(ctx, destination); err == nil {
				if mode.IsDir() {
					kind = "copy"
				} else if mode&fs.ModeSymlink != 0 {
					kind = "symlink"
				}
			} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		}
		if kind == "symlink" && s.options.Action == "install" {
			if mode, err := s.target.EntryMode(ctx, destination); err == nil && mode.IsDir() {
				raw, e := s.target.ReadFile(path.Join(destination, "SKILL.md"), maxFileBytes)
				version, vErr := s.target.ReadFile(path.Join(destination, "VERSION"), 256)
				want, wErr := tenetora.LifecycleInstruction(name)
				if e == nil && vErr == nil && wErr == nil && bytes.Equal(raw, want) && string(version) == source.Version+"\n" {
					kind = "copy"
				}
			}
		}
		item := lifecycleSkillMode{Path: destination, Kind: kind}
		if kind == "symlink" {
			item.Backing = path.Join(s.modeSourceRoot(source), name)
			for _, leaf := range []string{"SKILL.md", "VERSION"} {
				replacement[path.Join(destination, leaf)] = path.Join(item.Backing, leaf)
			}
		}
		spec.Skills = append(spec.Skills, item)
	}
	s.lifecycle = spec
	values := make([]resource, len(resources))
	for n, r := range resources {
		values[n] = r
		if next, ok := replacement[r.Path]; ok {
			values[n].Path = next
		}
	}
	slices.SortFunc(values, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return values, nil
}
func (s *selected) lifecyclePaths(source sourceIdentity, spec *lifecycleModes) (map[string]bool, error) {
	base := s.lifecycleBase()
	if base == "" {
		if spec != nil {
			return nil, ErrConflict
		}
		return nil, nil
	}
	if spec == nil || len(spec.Skills) != len(tenetora.LifecycleSkills()) || !validSource(source) || spec.Generation != "" && !idPattern.MatchString(spec.Generation) || spec.Generation != "" && allLifecycleCopies(spec) {
		return nil, ErrConflict
	}
	paths := map[string]bool{}
	for n, name := range tenetora.LifecycleSkills() {
		item := spec.Skills[n]
		if item.Path != path.Join(base, name) || (item.Kind != "copy" && item.Kind != "symlink") {
			return nil, ErrConflict
		}
		prefix := item.Path
		if item.Kind == "symlink" {
			if item.Backing != path.Join(s.modeSourceRootFor(source, spec), name) {
				return nil, ErrConflict
			}
			prefix = item.Backing
		} else if item.Backing != "" {
			return nil, ErrConflict
		}
		for _, leaf := range []string{"SKILL.md", "VERSION"} {
			paths[path.Join(prefix, leaf)] = true
		}
	}
	return paths, nil
}
func (s *selected) validateLifecycleIntent(i intent) error {
	s = s.runtimeRecordView(i.Runtime).marketplaceIntentRecordView(i)
	if codexCanonicalGlobal(s.options) && i.CodexProject != nil {
		if !s.profileRecordResources(i.Resources, i.Source, i.Lifecycle, codexIntentSpec(i.Codex), &i.CodexProject.Spec, projectOtherSpecs(i.CodexProject)) {
			return ErrConflict
		}
		return nil
	}
	if i.Lifecycle == nil {
		if s.lifecycleBase() == "" {
			return nil
		}
		if !s.lifecycleResourceHeaders(i.Resources, i.Source, s.legacyCopyModes()) {
			return ErrConflict
		}
		return nil
	}
	if !s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle) {
		return ErrConflict
	}
	return nil
}
func (s *selected) validateLifecycleReceipt(r receipt) error {
	s = s.runtimeRecordView(r.Runtime).marketplaceRecordView(r.Lifecycle, r.Claude, r.Codex)
	if codexCanonicalGlobal(s.options) && r.CodexProject != nil {
		if r.Codex != nil {
			headers := receiptHeaders(r)
			if r.Lifecycle != nil || len(r.Links) != 0 || !s.codexNativeProjectResourceSet(headers, r.Source, r.Codex, r.CodexProject, r.CodexProjects) {
				return ErrConflict
			}
			return nil
		}
		clone := *s
		clone.resources = nil
		for _, p := range s.codexAllProjectSpecs(r.CodexProject, r.CodexProjects) {
			clone.resources = append(clone.resources, resource{Path: p.Path})
		}
		return clone.validateLifecycleReceiptBase(r)
	}
	return s.validateLifecycleReceiptBase(r)
}
func (s *selected) validateLifecycleReceiptBase(r receipt) error {
	if r.CodexProject == nil && s.options.codexProjectLayout != nil && s.options.codexProjectLayout.Legacy != nil {
		return s.options.codexProjectLayout.Legacy.old.validateLifecycleReceipt(r)
	}
	if r.Lifecycle == nil {
		if len(r.Links) > 0 {
			return ErrConflict
		}
		if s.lifecycleBase() == "" {
			return nil
		}
		headers := make([]resource, 0, len(r.Resources))
		for _, proof := range r.Resources {
			headers = append(headers, resource{Path: proof.Path, SHA256: proof.SHA, Mode: proof.Mode})
		}
		if !s.lifecycleResourceHeaders(headers, r.Source, s.legacyCopyModes()) {
			return ErrConflict
		}
		return nil
	}
	paths, err := s.lifecyclePaths(r.Source, r.Lifecycle)
	if err != nil {
		return err
	}
	if r.Lifecycle == nil {
		if len(r.Links) > 0 {
			return ErrConflict
		}
		return nil
	}
	expectedLinks := map[string]lifecycleSkillMode{}
	for _, item := range r.Lifecycle.Skills {
		if item.Kind == "symlink" {
			expectedLinks[item.Path] = item
		}
	}
	if len(r.Links) != len(expectedLinks) {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, link := range r.Links {
		item, ok := expectedLinks[link.Path]
		if !ok || seen[link.Path] || link.TargetRoot != item.Backing || link.Root != s.target.Fingerprint() || !nativeIDPattern.MatchString(link.FileID) || !nativeIDPattern.MatchString(link.ParentID) || !nativeIDPattern.MatchString(link.TargetID) || !hashPattern.MatchString(link.SHA) {
			return ErrConflict
		}
		seen[link.Path] = true
	}
	headers := make([]resource, 0, len(r.Resources))
	for _, proof := range r.Resources {
		headers = append(headers, resource{Path: proof.Path, SHA256: proof.SHA, Mode: proof.Mode})
	}
	if !s.lifecycleResourceHeaders(headers, r.Source, r.Lifecycle) {
		return ErrConflict
	}
	for _, proof := range r.Resources {
		if strings.HasPrefix(proof.Path, s.modeSourceRoot(r.Source)+"/") && !paths[proof.Path] {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) lifecycleKnownPath(name string) bool {
	base := s.lifecycleBase()
	if base == "" {
		return false
	}
	for _, skill := range tenetora.LifecycleSkills() {
		for _, leaf := range []string{"SKILL.md", "VERSION"} {
			if name == path.Join(base, skill, leaf) {
				return true
			}
		}
	}
	prefix := path.Join(s.binding.Target, ".tenetora-go", s.binding.UnitID, "sources") + "/"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(name, prefix), "/")
	return len(parts) == 4 && lifecycleSourceNameValid(parts[0]) && parts[1] == "skills" && slices.Contains(tenetora.LifecycleSkills(), parts[2]) && (parts[3] == "SKILL.md" || parts[3] == "VERSION")
}
func (s *selected) lifecycleFeedback(result *Result) {
	result.RequestedMode = s.options.Mode
	resolved := "copy"
	if s.lifecycle != nil {
		resolved = s.lifecycle.Skills[0].Kind
		for _, item := range s.lifecycle.Skills {
			if item.Kind != resolved {
				resolved = "mixed"
			}
		}
	}
	result.Mode = resolved
	result.ResourceCount = len(s.resources)
	if s.lifecycle != nil {
		for _, item := range s.lifecycle.Skills {
			if item.Kind == "symlink" {
				result.ResourceCount++
			}
		}
	}
}
func (s *selected) verifyLifecycleLinks(ctx context.Context, r receipt) error {
	if err := s.validateLifecycleReceipt(r); err != nil {
		return err
	}
	for _, link := range r.Links {
		if err := s.target.CheckSymlink(ctx, link); err != nil {
			return err
		}
	}
	return nil
}
func (s *selected) applyLifecycleLinks(ctx context.Context, o *operation, current receipt) error {
	if s.lifecycle == nil {
		return nil
	}
	before := map[string]safeio.SymlinkProof{}
	for _, proof := range current.Links {
		before[proof.Path] = proof
	}
	o.Proposal.Links = []safeio.SymlinkProof{}
	for _, item := range s.lifecycle.Skills {
		if item.Kind != "symlink" {
			continue
		}
		previous, exists := before[item.Path]
		if exists && previous.TargetRoot == item.Backing {
			if err := s.target.CheckSymlink(ctx, previous); err != nil {
				return err
			}
			o.Proposal.Links = append(o.Proposal.Links, previous)
			continue
		}
		if err := checkpoint(ctx, s.options, "before-link:"+item.Path); err != nil {
			return err
		}
		entry := lifecycleLinkEntry{Path: item.Path}
		if exists {
			entry.Previous = &previous
		}
		o.LinkEntries = append(o.LinkEntries, entry)
		index := len(o.LinkEntries) - 1
		if err := s.saveOperation(ctx, o); err != nil {
			return err
		}
		var prior *safeio.SymlinkProof
		if exists {
			prior = &previous
		}
		parentID := s.binding.TargetID
		for _, d := range o.Directories {
			if d.Path == path.Dir(item.Path) {
				parentID = d.NativeID
			}
		}
		backingID := ""
		backingFiles := 0
		for _, p := range o.Proposal.Resources {
			if path.Dir(p.Path) == item.Backing {
				backingFiles++
				if backingID != "" && backingID != p.ParentID {
					return ErrConflict
				}
				backingID = p.ParentID
			}
		}
		if backingFiles != 2 {
			return ErrConflict
		}
		proof, err := s.target.PublishDirectorySymlink(ctx, item.Path, item.Backing, parentID, backingID, prior, func(proof safeio.SymlinkProof) error {
			o.LinkEntries[index].Current = &proof
			o.Proposal.Links = append(o.Proposal.Links, proof)
			return s.saveOperation(ctx, o)
		})
		if err != nil {
			return err
		}
		if o.LinkEntries[index].Current == nil || *o.LinkEntries[index].Current != proof {
			return ErrConflict
		}
		if err := checkpoint(ctx, s.options, "after-link:"+item.Path); err != nil {
			return err
		}
	}
	slices.SortFunc(o.Proposal.Links, func(a, b safeio.SymlinkProof) int { return strings.Compare(a.Path, b.Path) })
	return s.saveOperation(ctx, o)
}
func (s *selected) rollbackLifecycleLinks(ctx context.Context, o *operation) error {
	for n := len(o.LinkEntries) - 1; n >= 0; n-- {
		entry := o.LinkEntries[n]
		if entry.Current != nil {
			if err := s.target.RestoreSymlink(ctx, entry.Previous, *entry.Current); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *selected) cleanupLifecycleLinks(ctx context.Context, o *operation) error {
	for _, entry := range o.LinkEntries {
		if entry.Current != nil {
			if err := s.target.CleanupSymlink(ctx, *entry.Current, entry.Previous); err != nil {
				return err
			}
		}
	}
	return nil
}

func sameLifecycleModes(a, b *lifecycleModes) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return a == nil && allLifecycleCopies(b) || b == nil && allLifecycleCopies(a)
	}
	return string(encode(a)) == string(encode(b))
}
func allLifecycleCopies(spec *lifecycleModes) bool {
	if spec == nil {
		return true
	}
	for _, item := range spec.Skills {
		if item.Kind != "copy" {
			return false
		}
	}
	return true
}
func (s *selected) lifecycleBackingDirectory(name string) bool {
	prefix := path.Join(s.binding.Target, ".tenetora-go", s.binding.UnitID, "sources") + "/"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(name, prefix), "/")
	return len(parts) == 3 && lifecycleSourceNameValid(parts[0]) && parts[1] == "skills" && slices.Contains(tenetora.LifecycleSkills(), parts[2])
}
func (s *selected) lifecycleResourceHeaders(headers []resource, source sourceIdentity, spec *lifecycleModes) bool {
	paths, err := s.lifecyclePaths(source, spec)
	if err != nil {
		return false
	}
	for _, r := range s.resources {
		if !s.lifecycleKnownPath(r.Path) {
			paths[r.Path] = true
		}
	}
	if len(paths) != len(headers) {
		return false
	}
	seen := map[string]bool{}
	for _, r := range headers {
		if !paths[r.Path] || seen[r.Path] || !hashPattern.MatchString(r.SHA256) || !s.resourceMode(r.Path, r.Mode) {
			return false
		}
		seen[r.Path] = true
	}
	return true
}
func (s *selected) lifecycleRecordedResources(source sourceIdentity, spec *lifecycleModes) []resource {
	paths, err := s.lifecyclePaths(source, spec)
	if err != nil {
		return nil
	}
	for _, r := range s.resources {
		if !s.lifecycleKnownPath(r.Path) {
			paths[r.Path] = true
		}
	}
	values := []resource{}
	for name := range paths {
		values = append(values, resource{Path: name})
	}
	if spec != nil {
		for _, item := range spec.Skills {
			if item.Kind == "symlink" {
				values = append(values, resource{Path: item.Path})
			}
		}
	}
	slices.SortFunc(values, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return values
}
func (s *selected) checkLifecycleSurface(ctx context.Context) error {
	if s.codexAdoption != nil {
		return s.checkCodexProfileAdoption(ctx)
	}
	if s.lifecycle == nil {
		return nil
	}
	if _, err := s.home.EntryKind(s.operationPath); err == nil || errors.Is(err, safeio.ErrFixedPending) {
		return nil
	} else if !recoveryInputMissing(err) {
		return err
	}
	for _, item := range s.lifecycle.Skills {
		if item.Kind == "symlink" {
			if _, err := s.target.EntryMode(ctx, item.Path); !recoveryInputMissing(err) {
				return errors.Join(ErrConflict, err)
			}
		}
	}
	return nil
}
func (s *selected) validateLifecycleOperation(o *operation, i intent) error {
	s = s.runtimeRecordView(i.Runtime).marketplaceIntentRecordView(i)
	if err := s.validateLifecycleChanges(o, i); err != nil {
		return err
	}
	if !sameLifecycleModes(i.Lifecycle, o.Proposal.Lifecycle) || !s.lifecycleResourceHeadersIfNeeded(i) {
		return ErrConflict
	}
	prior := map[string]safeio.SymlinkProof{}
	if len(o.PreviousReceipt) > 0 {
		r, err := s.decodeReceipt(o.PreviousReceipt)
		if err != nil {
			return err
		}
		for _, p := range r.Links {
			prior[p.Path] = p
		}
	}
	if i.CodexAdoption != nil {
		for _, p := range i.CodexAdoption.Links {
			prior[p.Path] = p
		}
	}
	desired := map[string]string{}
	if i.Lifecycle != nil {
		for _, item := range i.Lifecycle.Skills {
			if item.Kind == "symlink" {
				desired[item.Path] = item.Backing
			}
		}
	}
	seen := map[string]bool{}
	for _, entry := range o.LinkEntries {
		if seen[entry.Path] || desired[entry.Path] == "" {
			return ErrConflict
		}
		seen[entry.Path] = true
		previous, found := prior[entry.Path]
		if (entry.Previous != nil) != found || found && *entry.Previous != previous {
			return ErrConflict
		}
		if entry.Current != nil && (entry.Current.Path != entry.Path || entry.Current.TargetRoot != desired[entry.Path] || entry.Current.Root != s.target.Fingerprint()) {
			return ErrConflict
		}
	}
	for _, p := range o.Proposal.Links {
		if desired[p.Path] != p.TargetRoot {
			return ErrConflict
		}
		authenticated := false
		if previous, found := prior[p.Path]; found && previous == p {
			authenticated = true
		}
		for _, entry := range o.LinkEntries {
			if entry.Current != nil && *entry.Current == p {
				authenticated = true
			}
		}
		if !authenticated {
			return ErrConflict
		}
	}
	return nil
}
func (s *selected) lifecycleResourceHeadersIfNeeded(i intent) bool {
	if codexCanonicalGlobal(s.options) && i.CodexProject != nil {
		return s.profileRecordResources(i.Resources, i.Source, i.Lifecycle, codexIntentSpec(i.Codex), &i.CodexProject.Spec, projectOtherSpecs(i.CodexProject))
	}
	return i.Lifecycle == nil || s.lifecycleResourceHeaders(i.Resources, i.Source, i.Lifecycle)
}

func (s *selected) lifecycleMaterializedPath(name string) string {
	if s.lifecycle != nil {
		for _, item := range s.lifecycle.Skills {
			if item.Kind == "symlink" && strings.HasPrefix(name, item.Backing+"/") {
				return item.Path + strings.TrimPrefix(name, item.Backing)
			}
		}
	}
	return name
}

func (s *selected) currentLifecycleBackingDirectory(name string) bool {
	if s.lifecyclePrior != nil && s.lifecyclePrior.Lifecycle != nil {
		for _, item := range s.lifecyclePrior.Lifecycle.Skills {
			if item.Kind == "symlink" && item.Backing == name {
				return true
			}
		}
	}
	return false
}

func (s *selected) legacyCopyModes() *lifecycleModes {
	if s.lifecycleBase() == "" {
		return nil
	}
	spec := &lifecycleModes{}
	for _, name := range tenetora.LifecycleSkills() {
		spec.Skills = append(spec.Skills, lifecycleSkillMode{Path: path.Join(s.lifecycleBase(), name), Kind: "copy"})
	}
	return spec
}

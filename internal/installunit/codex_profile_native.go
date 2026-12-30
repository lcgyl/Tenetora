package installunit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// This is a request-local routing hint, never an ownership grant. The selected
// canonical controller, immutable history and actual Before objects are still
// authenticated under their original target and unit locks before publication.
func routeCodexCanonicalNative(ctx context.Context, o *Options) error {
	if !codexGlobal(o.Tool, o.Scope) || o.codexOldProfile != nil || o.CodexHooks == "project" || o.CodexHooks == "off" {
		return nil
	}
	profile, err := codexProjectProfile(*o)
	if err != nil {
		return err
	}
	root := filepath.VolumeName(profile) + string(filepath.Separator)
	target, err := safeio.Open(root)
	if err != nil {
		return err
	}
	defer target.Close()
	relative, err := filepath.Rel(root, profile)
	if err != nil {
		return err
	}
	meta, err := target.SelectMetadata(ctx, filepath.ToSlash(relative), safeio.MetadataObserve)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil {
		return err
	}
	home, err := safeio.Open(o.Homes.RuntimeHome)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer home.Close()
	entries, err := home.ReadDirBounded(ctx, stateDirectory, maxTransactions*4)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	found := ""
	var hint receipt
	for _, entry := range entries {
		if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) {
			continue
		}
		var r receipt
		w, e := readWire(ctx, home, path.Join(stateDirectory, entry.Name(), "current.json"))
		if errors.Is(e, safeio.ErrFixedPending) {
			w, e = readWire(ctx, home, path.Join(stateDirectory, entry.Name(), "operation.json"))
			if e != nil {
				return e
			}
			var op operation
			if w.present && json.Unmarshal(w.raw, &op) == nil {
				r = op.Proposal
			}
		} else if e == nil && w.present {
			_ = json.Unmarshal(w.raw, &r)
		}
		if e != nil {
			return e
		}
		w.close()
		if r.Binding.Tool != "codex" || r.Binding.Scope != "global" || r.Binding.TargetID != facts.NativeID || r.Binding.StoreSHA256 != target.Fingerprint() || r.Binding.HomeSHA256 != digest([]byte(o.Homes.RuntimeHome)) || r.Binding.ProjectSHA256 != "" || r.CodexProject == nil {
			continue
		}
		if found != "" && found != entry.Name() {
			return ErrConflict
		}
		found = entry.Name()
		hint = r
	}
	if found != "" {
		o.codexProjectMode = "native"
		matched := false
		allOff := true
		for _, spec := range append(append([]codexProjectSpec{}, hint.CodexProjects...), *hint.CodexProject) {
			matched = matched || spec.ProjectRoot == o.Root
			allOff = allOff && spec.Mode == "off"
		}
		if !matched && allOff {
			o.codexDescriptorRoot = hint.CodexProject.ProjectRoot
		}
	}
	return meta.CheckDirectory(ctx, target, filepath.ToSlash(relative))
}
func (s *selected) codexCanonicalNative() bool {
	return codexCanonicalGlobal(s.options) && s.options.codexProjectMode == "native"
}
func codexDescriptorRoot(o Options) string {
	if o.codexDescriptorRoot != "" {
		return o.codexDescriptorRoot
	}
	return o.Root
}
func (s *selected) codexProjectOff() bool {
	return s.options.CodexHooks == "off" || s.codexCanonicalNative()
}
func codexIntentSpec(i *codexIntent) *codexSpec {
	if i == nil {
		return nil
	}
	return &i.Spec
}
func receiptHeaders(r receipt) []resource {
	v := make([]resource, 0, len(r.Resources))
	for _, p := range r.Resources {
		v = append(v, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
	}
	return v
}
func (s *selected) codexNativeProjectResourceSet(headers []resource, source sourceIdentity, native *codexSpec, primary *codexProjectSpec, others []codexProjectSpec) bool {
	if !codexCanonicalGlobal(s.options) || !s.validCodexSpec(native, source) || primary == nil {
		return false
	}
	expected, err := s.codexResources(source, native)
	if err != nil {
		return false
	}
	paths := map[string]bool{}
	for _, r := range expected {
		paths[r.Path] = true
	}
	for _, spec := range s.codexAllProjectSpecs(primary, others) {
		if !s.validCodexRecordedProject(spec) || spec.Mode != "off" || paths[spec.Path] {
			return false
		}
		paths[spec.Path] = true
	}
	if len(paths) != len(headers) {
		return false
	}
	for _, r := range headers {
		if !paths[r.Path] || !hashPattern.MatchString(r.SHA256) || !s.resourceMode(r.Path, r.Mode) {
			return false
		}
		delete(paths, r.Path)
	}
	return len(paths) == 0
}
func (s *selected) validateCodexNativePrune(current receipt) error {
	if !s.codexCanonicalNative() {
		return nil
	}
	if current.Revision == 0 || current.CodexProject == nil || s.codexProject.previousSpec == nil {
		return fmt.Errorf("native reverse transition requires the selected project's authenticated owner descriptor: %w", ErrConflict)
	}
	for _, spec := range s.codexAllProjectSpecs(current.CodexProject, current.CodexProjects) {
		if spec.Mode == "off" {
			continue
		}
		if s.codexRecordedProjectRoot(spec) != codexDescriptorRoot(s.options) {
			return fmt.Errorf("another Codex project fallback remains enabled; turn that project off before native migration: %w", ErrConflict)
		}
		if !s.options.PruneShadowed {
			return fmt.Errorf("project fallback requires explicit --prune-shadowed before native migration: %w", ErrConflict)
		}
	}
	return nil
}
func (s *selected) codexPreparedProjectResources() []resource {
	if !s.codexCanonicalNative() || s.codexProject == nil {
		return nil
	}
	var values []resource
	add := func(d *codexDocumentInput) {
		if d != nil {
			values = append(values, resource{Path: d.name, SHA256: digest(d.merged), Mode: d.mode, Content: append([]byte{}, d.merged...)})
		}
	}
	add(s.codexProject.document)
	for _, p := range s.codexProject.others {
		add(p.document)
	}
	return values
}

// AssessCodexNativeTransition is strictly query-only. It repeats the complete
// canonical history and current resource checks and project merge observation;
// the mutating SDK runs only later in the writer's private staging profile.
func AssessCodexNativeTransition(ctx context.Context, o Options) (eligible bool, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			eligible = false
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return false, err
	}
	if !codexGlobal(o.Tool, o.Scope) || o.CodexHooks == "project" || o.CodexHooks == "off" {
		return false, nil
	}
	s, err := selectUnitPhase(ctx, o, true)
	if recoveryInputMissing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer s.close()
	if !s.codexCanonicalNative() {
		return false, nil
	}
	controller, err := s.selectController(ctx)
	if err != nil {
		return false, err
	}
	defer controller.close()
	if err := controller.check(ctx, s); err != nil {
		return false, err
	}
	if _, err := s.home.EntryKind(s.operationPath); errors.Is(err, safeio.ErrFixedPending) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	op, err := s.readOperationReadonly(ctx)
	if err != nil || op == nil {
		return false, errors.Join(ErrConflict, err)
	}
	defer op.wire.close()
	view, err := s.selectRecovery(ctx, op)
	if err != nil {
		return false, err
	}
	defer view.close()
	if view.pending || !view.terminalPresent {
		// The original recovery assessor below owns pending transaction routing.
		// This observation must not prevent the actual writer from resuming it.
		return false, nil
	}
	if err := s.verifyReceipt(ctx, view.current); err != nil {
		return false, err
	}
	if err := s.prepareCodexProject(ctx, view.current); err != nil {
		return false, err
	}
	return true, errors.Join(view.check(ctx, s), controller.check(ctx, s), s.checkRoots(ctx, true))
}
func codexNativeRetirement(i intent) bool {
	if i.Codex == nil || i.CodexProject == nil || i.Lifecycle != nil {
		return false
	}
	for _, p := range codexIntentProjects(i.CodexProject) {
		if p.Spec.Mode != "off" {
			return false
		}
	}
	return true
}

// Reserve the largest publication/removal journal before any public resource
// changes. These synthetic values measure bytes only and are never decoded,
// persisted, or accepted as issued ownership proofs. Keeping every old proof
// and both Before/After proofs overestimates the actual bounded transaction.
// This permits original item counts whenever their complete recovery evidence
// fits; saturation is refused before publication, rather than during rollback.
func (s *selected) checkCodexNativeJournalEnvelope(o *operation, i intent, current receipt) error {
	if !s.codexCanonicalNative() {
		return nil
	}
	upper := *o
	upper.IntentSHA256 = strings.Repeat("f", 64)
	upper.Status = strings.Repeat("s", 128)
	upper.ReceiptPublication.Status = strings.Repeat("s", 128)
	upper.ReceiptPublication.Target = s.currentPath
	upper.ReceiptPublication.RecoveryPath = path.Join(s.unitDir, ".tenetora-fixed-"+strings.Repeat("f", 32))
	upper.Proposal = o.Proposal
	upper.Proposal.Resources = append([]safeio.PublicationProof{}, current.Resources...)
	upper.Entries = nil
	nonce := strings.Repeat("f", 32)
	nativeID := strings.Repeat("f", 128) // exceeds POSIX dev/inode representation
	for _, r := range i.Resources {
		p := safeio.PublicationProof{Format: "tenetora-go-publication-v1", Root: s.target.Fingerprint(), Path: r.Path, Temporary: path.Join(path.Dir(r.Path), ".tenetora-write-"+nonce), Anchor: path.Join(path.Dir(r.Path), ".tenetora-init-pub-"+nonce), ParentID: nativeID, FileID: nativeID, SHA: r.SHA256, Mode: r.Mode}
		before := p
		removal := safeio.RemovalProof{PrivatePath: path.Join(path.Dir(r.Path), ".tenetora-remove-"+nonce), DirectoryID: nativeID, Original: r.Path, SHA256: r.SHA256, MaxBytes: s.resourceLimit(r.Path)}
		upper.Proposal.Resources = append(upper.Proposal.Resources, p)
		upper.Entries = append(upper.Entries, entry{Path: r.Path, Previous: &before, Current: &p, Removal: &removal})
	}
	for _, p := range current.Resources {
		if s.codexLoosePath(p.Path) {
			prior := p
			removal := safeio.RemovalProof{PrivatePath: path.Join(path.Dir(p.Path), ".tenetora-remove-"+nonce), DirectoryID: nativeID, Original: p.Path, SHA256: p.SHA, MaxBytes: s.resourceLimit(p.Path)}
			upper.Entries = append(upper.Entries, entry{Path: p.Path, Previous: &prior, Retirement: &removal})
		}
	}
	if len(encode(upper)) > maxMetadataBytes {
		return fmt.Errorf("canonical Codex native journal and complete compensation evidence exceed the supported metadata envelope; resources preserved: %w", ErrConflict)
	}
	return nil
}

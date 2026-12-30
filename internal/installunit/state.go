package installunit

import (
	"context"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var hashPattern = lazypattern.New(`^[a-f0-9]{64}$`)
var idPattern = lazypattern.New(`^[a-f0-9]{32}$`)
var nativeIDPattern = lazypattern.New(`^(unix-[a-f0-9]+-[a-f0-9]+|windows-v1-[a-f0-9]{16}-[a-f0-9]{32})$`)

type wire struct {
	path    string
	raw     []byte
	present bool
	version *safeio.InputVersion
}

func (w *wire) close() {
	if w != nil {
		if w.version != nil {
			_ = w.version.Close()
		}
	}
}
func readWire(ctx context.Context, store *safeio.Store, name string) (*wire, error) {
	raw, version, err := store.SelectInput(ctx, name, maxMetadataBytes, safeio.InputPrivateState)
	if os.IsNotExist(err) {
		return &wire{path: name}, nil
	}
	if err != nil {
		return nil, err
	}
	confirmed, err := store.ReadInput(ctx, name, maxMetadataBytes, version)
	if err != nil || string(confirmed) != string(raw) {
		_ = version.Close()
		return nil, errors.Join(err, ErrConflict)
	}
	return &wire{path: name, raw: raw, present: true, version: version}, nil
}
func saveWire(ctx context.Context, store *safeio.Store, name string, previous **wire, content []byte) error {
	if len(content) > maxMetadataBytes {
		return ErrConflict
	}
	if *previous == nil {
		w, err := readWire(ctx, store, name)
		if err != nil {
			return err
		}
		*previous = w
	}
	w := *previous
	if w.version != nil {
		if err := w.version.Check(ctx, store, name); err != nil {
			return err
		}
	}
	var err error
	if !w.present {
		err = store.PublishModeContext(ctx, name, content, 0600)
	} else {
		err = store.ReplaceInput(ctx, name, digest(w.raw), 0600, w.version, content, 0600, maxMetadataBytes)
	}
	if err != nil {
		return err
	}
	w.close()
	*previous = nil
	w, err = readWire(ctx, store, name)
	if err != nil {
		return err
	}
	*previous = w
	return store.ConfirmFileDurable(ctx, name, digest(content), maxMetadataBytes)
}

func (s *selected) validBinding(value binding) bool {
	return value == s.binding && hashPattern.MatchString(value.UnitID) && hashPattern.MatchString(value.HomeSHA256) && nativeIDPattern.MatchString(value.HomeID) && hashPattern.MatchString(value.StoreSHA256) && nativeIDPattern.MatchString(value.StoreID) && nativeIDPattern.MatchString(value.TargetID) && supportedUnitScope(value.Tool, value.Scope)
}
func validSource(s sourceIdentity) bool {
	return s.Version != "" && len(s.Version) < 128 && hashPattern.MatchString(s.ManifestSHA256) && hashPattern.MatchString(s.SourceSHA256) && hashPattern.MatchString(s.BinarySHA256)
}
func (s *selected) validPath(name string) bool {
	if s.codexProjectDocument(name) {
		return true
	}
	if s.lifecycleKnownPath(name) {
		return true
	}
	if s.dsh != nil {
		return s.dshKnownPath(name)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		return s.zcodeKnownPath(name)
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		return s.codexKnownPath(name)
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		return s.claudeKnownPath(name)
	}
	if runtimeAdapter(s.options.Tool) && name == s.primaryRuntimePath() {
		return true
	}
	for _, r := range s.resources {
		if name == r.Path {
			return true
		}
	}
	return false
}
func (s *selected) validProof(p safeio.PublicationProof, name string) bool {
	return p.Format == "tenetora-go-publication-v1" && p.Root == s.target.Fingerprint() && p.Path == name && s.validPath(name) && hashPattern.MatchString(p.SHA) && s.resourceMode(name, p.Mode) && nativeIDPattern.MatchString(p.ParentID) && nativeIDPattern.MatchString(p.FileID) && path.Dir(p.Anchor) == path.Dir(name) && path.Dir(p.Temporary) == path.Dir(name) && regexp.MustCompile(`^\.tenetora-init-pub-[a-f0-9]{32}$`).MatchString(path.Base(p.Anchor)) && regexp.MustCompile(`^\.tenetora-write-[a-f0-9]{32}$`).MatchString(path.Base(p.Temporary))
}
func (s *selected) decodeReceipt(raw []byte) (receipt, error) {
	if s.legacyCodexReceipt(raw) {
		return s.options.codexProjectLayout.Legacy.old.decodeReceipt(raw)
	}
	var r receipt
	if strictjson.Decode(raw, &r) != nil || s.validateRuntimeRecord(r.Runtime) != nil {
		return r, ErrConflict
	}
	if r.MachineRestore != nil {
		return s.decodeMachineRestoreReceipt(r)
	}
	s = s.zcodeRecordView(r.Binding, r.Source, r.ZCode)
	s = s.runtimeRecordView(r.Runtime).marketplaceRecordView(r.Lifecycle, r.Claude, r.Codex)
	if r.Format != receiptFormat || !s.validBinding(r.Binding) || r.Revision == 0 || !idPattern.MatchString(r.TransactionID) || !validSource(r.Source) || (!nativeGlobal(s.options.Tool, s.options.Scope) && len(r.Resources) != len(s.resources)) {
		return r, ErrConflict
	}
	if r.CursorRetirement != nil && (s.options.Tool != "cursor" || !runtimeRecordShadow(r.Runtime) || !s.cursorHooks(r.CursorRetirement.Path) || !s.validProof(*r.CursorRetirement, r.CursorRetirement.Path)) {
		return r, ErrConflict
	}
	if runtime.GOOS == "windows" {
		if err := s.windowsReceiptShape(r); err != nil {
			return r, err
		}
	}
	if err := s.validateLifecycleReceipt(r); err != nil {
		return r, err
	}
	if s.dsh != nil {
		headers := make([]resource, 0, len(r.Resources))
		for _, proof := range r.Resources {
			headers = append(headers, resource{Path: proof.Path, SHA256: proof.SHA, Mode: proof.Mode})
		}
		if !(r.Lifecycle != nil && r.DSH != nil && r.DSH.Mode == "skills-only") && !s.dshResourceSet(headers, r.Source, r.DSH) {
			return r, ErrConflict
		}
	} else if r.DSH != nil {
		return r, ErrConflict
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		headers := make([]resource, 0, len(r.Resources))
		for _, proof := range r.Resources {
			headers = append(headers, resource{Path: proof.Path, SHA256: proof.SHA, Mode: proof.Mode})
		}
		if !s.zcodeResourceSet(headers, r.Source, r.ZCode) {
			return r, ErrConflict
		}
	} else if r.ZCode != nil {
		return r, ErrConflict
	}
	if codexGlobal(s.options.Tool, s.options.Scope) && s.codexProject == nil {
		headers := make([]resource, 0, len(r.Resources))
		for _, p := range r.Resources {
			headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
		}
		if !(r.Lifecycle != nil && r.Codex == nil) && !s.codexResourceSet(headers, r.Source, r.Codex) {
			return r, ErrConflict
		}
	}
	if s.codexProject != nil {
		if r.CodexProject == nil || !s.validCodexRecordedProject(*r.CodexProject) || !codexCanonicalGlobal(s.options) && (r.CodexProject.Path != s.codexProjectPath() || r.CodexProject.ProjectID != s.codexProject.spec.ProjectID) || !hashPattern.MatchString(r.CodexProject.Fingerprint) || r.Codex != nil && !codexCanonicalGlobal(s.options) {
			return r, ErrConflict
		}
	} else if r.CodexProject != nil {
		return r, ErrConflict
	}
	if !codexGlobal(s.options.Tool, s.options.Scope) && r.Codex != nil {
		return r, ErrConflict
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		headers := make([]resource, 0, len(r.Resources))
		for _, p := range r.Resources {
			headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
		}
		if !(r.Lifecycle != nil && r.Claude == nil) && !s.claudeResourceSet(headers, r.Source, r.Claude) {
			return r, ErrConflict
		}
	} else if r.Claude != nil {
		return r, ErrConflict
	}
	seen := map[string]bool{}
	for _, p := range r.Resources {
		if seen[p.Path] || !s.validProof(p, p.Path) {
			return r, ErrConflict
		}
		seen[p.Path] = true
	}
	return r, nil
}
func (s *selected) decodeOperation(raw []byte) (operation, error) {
	if s.legacyCodexOperation(raw) {
		return s.options.codexProjectLayout.Legacy.old.decodeOperation(raw)
	}
	var o operation
	if strictjson.Decode(raw, &o) != nil || s.validateRuntimeRecord(o.Proposal.Runtime) != nil {
		return o, ErrConflict
	}
	if o.Proposal.MachineRestore != nil {
		return s.decodeMachineRestoreOperation(o)
	}
	s = s.zcodeRecordView(o.Binding, o.Source, o.Proposal.ZCode)
	s = s.runtimeRecordView(o.Proposal.Runtime).marketplaceRecordView(o.Proposal.Lifecycle, o.Proposal.Claude, o.Proposal.Codex)
	if o.Format != operationFormat || !s.validBinding(o.Binding) || o.Revision == 0 || !idPattern.MatchString(o.ID) || !validSource(o.Source) || !hashPattern.MatchString(o.IntentSHA256) || !slices.Contains([]string{"applying", "committed", "rolled-back", "recovery-required"}, o.Status) || len(o.Entries) > 128 || len(o.Directories) > 128 {
		return o, ErrConflict
	}
	if runtime.GOOS == "windows" {
		if err := s.windowsOperationShape(o); err != nil {
			return o, err
		}
	}
	if !nativeGlobal(s.options.Tool, s.options.Scope) && s.lifecycleBase() == "" && (len(o.Entries) > len(s.resources) || len(o.Directories) > len(s.resourceDirectories())) {
		return o, ErrConflict
	}
	if o.Proposal.TransactionID != o.ID || o.Proposal.Revision != o.Revision || o.Proposal.Binding != o.Binding || o.Proposal.Source != o.Source {
		return o, ErrConflict
	}
	if len(o.PreviousReceipt) > 0 {
		r, err := s.decodeReceipt(o.PreviousReceipt)
		if err != nil || r.Revision >= o.Revision {
			return o, ErrConflict
		}
	}
	seen := map[string]bool{}
	for _, entry := range o.Entries {
		if !s.validPath(entry.Path) || seen[entry.Path] {
			return o, ErrConflict
		}
		seen[entry.Path] = true
		for _, p := range []*safeio.PublicationProof{entry.Previous, entry.Current} {
			if p != nil && !s.validProof(*p, entry.Path) {
				return o, ErrConflict
			}
		}
		if entry.Retirement != nil {
			r := entry.Retirement
			retiring := s.runtimeRetirement(o.Proposal.Runtime, entry.Path) || claudeGlobal(s.options.Tool, s.options.Scope) && o.Proposal.Claude != nil && s.claudeLoosePath(entry.Path) || codexGlobal(s.options.Tool, s.options.Scope) && o.Proposal.Codex != nil && s.codexLoosePath(entry.Path)
			if !retiring || entry.Previous == nil || entry.Current != nil || safeio.ValidateRemovalProof(*r) != nil || r.Original != entry.Path || r.SHA256 != entry.Previous.SHA || r.MaxBytes != s.resourceLimit(entry.Path) || path.Dir(r.PrivatePath) != path.Dir(entry.Path) {
				return o, ErrConflict
			}
		}
		if entry.Removal != nil {
			if entry.Current == nil || safeio.ValidateRemovalProof(*entry.Removal) != nil || !removalMatchesPublication(*entry.Removal, *entry.Current) || entry.Removal.Original != entry.Path || path.Dir(entry.Removal.PrivatePath) != path.Dir(entry.Path) || entry.Removal.SHA256 != entry.Current.SHA || entry.Removal.MaxBytes != s.resourceLimit(entry.Path) {
				return o, ErrConflict
			}
		}
	}
	directoryNames := map[string]bool{}
	recordResources := s.resources
	if o.Proposal.Lifecycle != nil {
		recordResources = s.lifecycleRecordedResources(o.Source, o.Proposal.Lifecycle)
	} else if s.lifecycleBase() != "" {
		recordResources = s.lifecycleRecordedResources(o.Source, s.legacyCopyModes())
	}
	if s.dsh != nil && o.Proposal.Lifecycle == nil {
		var err error
		recordResources, err = s.dshResources(o.Source, o.Proposal.DSH)
		if err != nil {
			return o, err
		}
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		var err error
		recordResources, err = s.zcodeResources(o.Source, o.Proposal.ZCode)
		if err != nil {
			return o, err
		}
	}
	if codexGlobal(s.options.Tool, s.options.Scope) && (s.codexProject == nil || o.Proposal.Codex != nil) && (o.Proposal.Lifecycle == nil || o.Proposal.Codex != nil) {
		var e error
		recordResources, e = s.codexResources(o.Source, o.Proposal.Codex)
		for _, spec := range s.codexAllProjectSpecs(o.Proposal.CodexProject, o.Proposal.CodexProjects) {
			recordResources = append(recordResources, resource{Path: spec.Path})
		}
		if e != nil {
			return o, ErrConflict
		}
	}
	if codexCanonicalGlobal(s.options) && o.Proposal.Codex == nil && o.Proposal.CodexProject != nil {
		for _, spec := range s.codexAllProjectSpecs(o.Proposal.CodexProject, o.Proposal.CodexProjects) {
			if !s.validCodexRecordedProject(spec) {
				return o, ErrConflict
			}
			recordResources = append(recordResources, resource{Path: spec.Path})
		}
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) && (o.Proposal.Lifecycle == nil || o.Proposal.Claude != nil) {
		var e error
		recordResources, e = s.claudeResources(o.Source, o.Proposal.Claude)
		if e != nil {
			return o, ErrConflict
		}
	}
	for _, d := range resourceDirectoriesFor(s.binding.Target, recordResources) {
		directoryNames[d] = true
	}
	seenDirectories := map[string]bool{}
	directoryIDs := map[string]string{s.binding.Target: s.binding.TargetID, ".": s.binding.StoreID}
	for _, d := range o.Directories {
		directoryIDs[d.Path] = d.NativeID
	}
	for _, d := range o.Directories {
		if !directoryNames[d.Path] || seenDirectories[d.Path] || !nativeIDPattern.MatchString(d.NativeID) || !nativeIDPattern.MatchString(d.ParentID) || d.ParentID != directoryIDs[path.Dir(d.Path)] || d.Created || !d.CreationUnproven {
			return o, ErrConflict
		}
		seenDirectories[d.Path] = true
	}
	return o, nil
}
func (s *selected) saveOperation(ctx context.Context, o *operation) error {
	raw := encode(o)
	if _, err := s.decodeOperation(raw); err != nil {
		return err
	}
	if err := s.checkRoots(ctx, false); err != nil {
		return err
	}
	if err := saveWire(ctx, s.home, s.operationPath, &o.wire, raw); err != nil {
		return err
	}
	o.removalObserved = false
	return nil
}

func (s *selected) readOperation(ctx context.Context) (*operation, error) {
	if err := s.recoverController(ctx); err != nil {
		return nil, err
	}
	return s.readOperationReadonly(ctx)
}

func (s *selected) readOperationReadonly(ctx context.Context) (*operation, error) {
	w, err := readWire(ctx, s.home, s.operationPath)
	if err != nil {
		return nil, err
	}
	if !w.present {
		w.close()
		return nil, nil
	}
	o, err := s.decodeOperation(w.raw)
	if err != nil {
		w.close()
		return nil, err
	}
	o.wire = w
	raw, err := s.home.ReadFile(s.intentPath(o.ID), maxMetadataBytes)
	if err != nil {
		w.close()
		return nil, err
	}
	i, err := s.decodeIntent(raw, o.ID)
	if err != nil || digest(raw) != o.IntentSHA256 || i.Binding != o.Binding || i.Revision != o.Revision || i.Source != o.Source || i.PreviousReceiptSHA256 != optionalDigest(o.PreviousReceipt) {
		w.close()
		return nil, ErrConflict
	}
	return &o, nil
}
func optionalDigest(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return digest(raw)
}
func (s *selected) intentPath(id string) string {
	return path.Join(s.unitDir, "transactions", id, "intent.json")
}
func (s *selected) terminalPath(id string) string {
	return path.Join(s.unitDir, "transactions", id, "terminal.json")
}

func (s *selected) floor(ctx context.Context) (terminal, error) {
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir+"/transactions", maxTransactions)
	if err != nil {
		return terminal{}, err
	}
	var floor terminal
	seenRevisions := map[uint64]bool{}
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			return floor, ErrConflict
		}
		w, err := readWire(ctx, s.home, s.terminalPath(entry.Name()))
		if err != nil {
			return floor, err
		}
		if !w.present {
			w.close()
			continue
		}
		intentRaw, err := s.home.ReadFile(s.intentPath(entry.Name()), maxMetadataBytes)
		if err != nil {
			w.close()
			return floor, err
		}
		i, err := s.decodeIntent(intentRaw, entry.Name())
		if err != nil {
			w.close()
			return floor, err
		}
		t, err := s.decodeTerminal(w.raw, entry.Name(), i, digest(intentRaw))
		w.close()
		if err != nil {
			return floor, ErrConflict
		}
		if t.Status == "committed" {
			if seenRevisions[t.Revision] {
				return floor, ErrConflict
			}
			seenRevisions[t.Revision] = true
			if t.Revision > floor.Revision {
				floor = t
			}
		}
	}
	return floor, nil
}

func (s *selected) loadCurrent(ctx context.Context) (receipt, []byte, error) {
	floor, err := s.floor(ctx)
	if err != nil {
		return receipt{}, nil, err
	}
	w, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return receipt{}, nil, err
	}
	defer w.close()
	if !w.present {
		if floor.Revision != 0 {
			return receipt{}, nil, ErrConflict
		}
		return receipt{}, nil, nil
	}
	r, err := s.decodeReceipt(w.raw)
	if err != nil {
		return r, nil, err
	}
	if floor.Revision != r.Revision || floor.ID != r.TransactionID || floor.ReceiptSHA256 != digest(w.raw) {
		return r, nil, ErrConflict
	}
	if err := s.verifyReceiptState(ctx, r, nil, s.options.Action == "update"); err != nil {
		return r, nil, err
	}
	return r, append([]byte{}, w.raw...), nil
}
func (s *selected) verifyReceipt(ctx context.Context, r receipt) error {
	return s.verifyReceiptWithDSHExtras(ctx, r, nil)
}

func (s *selected) verifyReceiptWithDSHExtras(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	return s.verifyReceiptState(ctx, r, extras, false)
}

func (s *selected) verifyReceiptState(ctx context.Context, r receipt, extras []safeio.PublicationProof, repairRegistry bool) error {
	if r.MachineRestore != nil {
		return s.verifyMachineRestoreReceipt(ctx, r)
	}
	missingZCodeCache := repairRegistry && s.zcodeCacheMissing(ctx, r)
	s = s.zcodeRecordView(r.Binding, r.Source, r.ZCode)
	if r.CodexProject == nil && s.options.codexProjectLayout != nil && s.options.codexProjectLayout.Legacy != nil {
		return s.options.codexProjectLayout.Legacy.old.verifyReceipt(ctx, r)
	}
	if err := s.verifyCodexProjectProjection(ctx, r); err != nil {
		return err
	}
	if err := s.verifyLifecycleLinks(ctx, r); err != nil {
		return err
	}
	if s.dsh != nil {
		if err := s.verifyDSHProjection(ctx, r); err != nil {
			return err
		}
		if err := s.verifyDSHInventory(ctx, r, extras); err != nil {
			return err
		}
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		if err := s.verifyZcodeProjectionForMaintenance(ctx, r, repairRegistry); err != nil {
			return err
		}
	}
	if r.ZCode != nil && !missingZCodeCache {
		if err := s.verifyZcodeInventory(ctx, r, nil); err != nil {
			return err
		}
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		if err := s.verifyCodexProjection(ctx, r); err != nil {
			return err
		}
	}
	if r.Codex != nil {
		if err := s.verifyCodexInventory(ctx, r, nil); err != nil {
			return err
		}
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		if err := s.verifyClaudeProjection(ctx, r); err != nil {
			return err
		}
	}
	if r.Claude != nil {
		if err := s.verifyClaudeInventory(ctx, r, nil); err != nil {
			return err
		}
	}
	if s.options.Tool == "cursor" && !runtimeRecordShadow(r.Runtime) {
		if err := s.verifyCursorProjection(ctx, r); err != nil {
			return err
		}
	}
	if missingZCodeCache {
		r.Resources = s.zcodeSharedProofs(r.Resources)
	}
	return s.verifyReceiptResources(ctx, r, false)
}

func (s *selected) verifyReceiptResources(ctx context.Context, r receipt, exact bool) error {
	for _, proof := range r.Resources {
		if !s.validProof(proof, proof.Path) {
			return ErrConflict
		}
		if !exact && (r.CodexProject != nil && s.codexProjectDocument(proof.Path) || r.DSH != nil && r.DSH.Mode == "native" && s.dshPatch(proof.Path) || s.cursorHooks(proof.Path) || r.Claude != nil && s.claudeDocument(proof.Path) || r.Codex != nil && s.codexDocument(proof.Path) || r.ZCode != nil && s.zcodeDocument(proof.Path)) {
			continue
		}
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return err
		}
		if runtime.GOOS == "windows" {
			if err := s.verifyWindowsPrivateResource(ctx, proof); err != nil {
				return err
			}
			continue
		}
		raw, err := s.target.ReadFile(proof.Path, s.resourceLimit(proof.Path))
		mode, e := s.target.EntryKind(proof.Path)
		if err != nil || e != nil || digest(raw) != proof.SHA || mode.Perm() != fs.FileMode(proof.Mode) {
			return ErrConflict
		}
	}
	return nil
}

func (s *selected) publishTerminal(ctx context.Context, o *operation, status, receiptSHA string) error {
	value := terminal{Format: terminalFormat, Binding: o.Binding, ID: o.ID, Revision: o.Revision, Status: status, IntentSHA256: o.IntentSHA256, ReceiptSHA256: receiptSHA}
	raw := encode(value)
	w, err := readWire(ctx, s.home, s.terminalPath(o.ID))
	if err != nil {
		return err
	}
	defer w.close()
	if len(w.raw) > 0 {
		if string(w.raw) != string(raw) {
			return ErrConflict
		}
		return s.home.ConfirmFileDurable(ctx, s.terminalPath(o.ID), digest(raw), maxMetadataBytes)
	}
	if err := s.home.PublishModeContext(ctx, s.terminalPath(o.ID), raw, 0600); err != nil {
		return err
	}
	return s.home.ConfirmFileDurable(ctx, s.terminalPath(o.ID), digest(raw), maxMetadataBytes)
}

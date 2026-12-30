package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const machineRestoreFormat = "tenetora-go-machine-unit-restore-v1"

// machineRestore links a forward restoration to the exact committed issued
// After and its actual recorded Before. These bytes live only in private unit
// journals; they are never an input capability supplied by the caller.
type machineRestore struct {
	Format            string                    `json:"format"`
	IssuedAfter       []byte                    `json:"issued_after"`
	Before            []byte                    `json:"before,omitempty"`
	CursorBefore      *safeio.PublicationProof  `json:"cursor_before,omitempty"`
	DSHPatchBefore    *safeio.PublicationProof  `json:"dsh_patch_before,omitempty"`
	ClaudeBefore      []safeio.PublicationProof `json:"claude_before,omitempty"`
	CodexBefore       *safeio.PublicationProof  `json:"codex_before,omitempty"`
	ProjectHook       *safeio.PublicationProof  `json:"project_hook_before,omitempty"`
	CodexAdopted      []safeio.PublicationProof `json:"codex_adopted_before,omitempty"`
	CodexAdoptedLinks []safeio.SymlinkProof     `json:"codex_adopted_links,omitempty"`
	ZCodeBefore       []safeio.PublicationProof `json:"zcode_before,omitempty"`
	CopyToLink        []lifecycleModeChange     `json:"copy_to_link,omitempty"`
	LinkToCopy        []lifecycleModeChange     `json:"link_to_copy,omitempty"`
	RetiredRuntime    *safeio.PublicationProof  `json:"retired_runtime,omitempty"`
	RetiredSkills     []safeio.PublicationProof `json:"retired_skills,omitempty"`
	RetiredSkillLinks []lifecycleModeChange     `json:"retired_skill_links,omitempty"`
}

func (m *machineRestore) authoredDocuments() []safeio.PublicationProof {
	if m.DSHPatchBefore != nil {
		return []safeio.PublicationProof{*m.DSHPatchBefore}
	}
	if m.CursorBefore != nil {
		return []safeio.PublicationProof{*m.CursorBefore}
	}
	if m.CodexBefore != nil {
		if m.ProjectHook != nil {
			return []safeio.PublicationProof{*m.CodexBefore, *m.ProjectHook}
		}
		return []safeio.PublicationProof{*m.CodexBefore}
	}
	if m.ProjectHook != nil {
		return append([]safeio.PublicationProof{*m.ProjectHook}, m.CodexAdopted...)
	}
	if len(m.CodexAdopted) != 0 {
		return m.CodexAdopted
	}
	if len(m.ZCodeBefore) != 0 {
		return m.ZCodeBefore
	}
	return m.ClaudeBefore
}

func (m *machineRestore) authoredBefore(name string) *safeio.PublicationProof {
	for _, proof := range m.authoredDocuments() {
		if proof.Path == name {
			return &proof
		}
	}
	return nil
}

func sameMachineRuntimeRecord(a, b *runtimeRoleRecord) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func sameMachineDSHSpec(a, b *dshSpec) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func (s *selected) machineRestorePair(m *machineRestore) (receipt, receipt, error) {
	if m == nil || m.Format != machineRestoreFormat || !machineLifecycleScope(s.options) && !machineRuntimeScope(s.options) || len(m.IssuedAfter) == 0 || len(m.IssuedAfter) > maxMetadataBytes || len(m.Before) > maxMetadataBytes {
		return receipt{}, receipt{}, ErrConflict
	}
	// Bound nested prior tombstones before decoding any recursive chain.
	nested := m.Before
	for depth := 0; len(nested) > 0; depth++ {
		if depth >= maxTransactions {
			return receipt{}, receipt{}, ErrConflict
		}
		var r receipt
		if strictjson.Decode(nested, &r) != nil {
			return receipt{}, receipt{}, ErrConflict
		}
		if r.MachineRestore == nil {
			break
		}
		nested = r.MachineRestore.Before
	}
	var issued receipt
	if strictjson.Decode(m.IssuedAfter, &issued) != nil || issued.MachineRestore != nil {
		return receipt{}, receipt{}, ErrConflict
	}
	issued, err := s.decodeReceipt(m.IssuedAfter)
	if err != nil {
		return receipt{}, receipt{}, err
	}
	var before receipt
	if len(m.Before) > 0 {
		before, err = s.decodeReceipt(m.Before)
		if err != nil {
			return receipt{}, receipt{}, err
		}
	}
	if before.Revision >= issued.Revision || before.Revision > 0 && before.Binding != issued.Binding {
		return receipt{}, receipt{}, ErrConflict
	}
	// An embedded receipt cannot self-authenticate a tombstone. Its original
	// immutable intent and committed terminal must still exist in this unit.
	iw, err := readWire(context.Background(), s.home, s.intentPath(issued.TransactionID))
	if err != nil {
		return receipt{}, receipt{}, err
	}
	defer iw.close()
	if !iw.present {
		return receipt{}, receipt{}, ErrConflict
	}
	original, err := s.decodeIntent(iw.raw, issued.TransactionID)
	if err != nil || original.MachineRestore != nil || original.PreviousReceiptSHA256 != optionalDigest(m.Before) {
		return receipt{}, receipt{}, errors.Join(ErrConflict, err)
	}
	if len(m.CopyToLink) != 0 || len(m.LinkToCopy) != 0 || len(m.RetiredSkillLinks) != 0 || len(original.ModeChanges) != 0 {
		changes := m.CopyToLink
		valid := validMachineCopyToLink(changes)
		switch {
		case len(m.LinkToCopy) != 0 && len(changes)+len(m.RetiredSkillLinks) == 0:
			changes = m.LinkToCopy
			valid = validMachineLinkToCopy(changes, issued)
		case len(m.RetiredSkillLinks) != 0 && len(changes)+len(m.LinkToCopy) == 0:
			changes = m.RetiredSkillLinks
			valid = s.machineConvertsMarketplaceFallback(before) && s.marketplaceNativeRetirement(original) &&
				validMachineRetiredSkillLinks(changes, before)
		case len(m.LinkToCopy)+len(m.RetiredSkillLinks) != 0:
			valid = false
		}
		if !valid || len(changes) != len(original.ModeChanges) {
			return receipt{}, receipt{}, ErrConflict
		}
		witness := operation{ID: issued.TransactionID, PreviousReceipt: m.Before, ModeChanges: changes}
		if err := s.validateLifecycleChanges(&witness, original); err != nil {
			return receipt{}, receipt{}, err
		}
	}
	if m.CursorBefore != nil && m.DSHPatchBefore != nil || len(m.ClaudeBefore) > 0 && (m.CursorBefore != nil || m.DSHPatchBefore != nil) {
		return receipt{}, receipt{}, ErrConflict
	}
	if m.CursorBefore != nil {
		if original.Cursor == nil || original.Cursor.Before == nil || *original.Cursor.Before != *m.CursorBefore || !s.cursorHooks(m.CursorBefore.Path) {
			return receipt{}, receipt{}, ErrConflict
		}
	}
	if retired := issued.CursorRetirement; retired != nil {
		if m.CursorBefore == nil || original.Cursor == nil || original.Cursor.RetiredDocument == nil ||
			original.Cursor.RetiredDocument.Path != retired.Path || original.Cursor.RetiredDocument.SHA256 != retired.SHA ||
			original.Cursor.RetiredDocument.Mode != retired.Mode {
			return receipt{}, receipt{}, ErrConflict
		}
	}
	if p := m.DSHPatchBefore; p != nil {
		if original.DSH == nil || original.DSH.Before == nil || *original.DSH.Before != *p || !s.dshPatch(p.Path) {
			return receipt{}, receipt{}, ErrConflict
		}
	}
	if original.Claude != nil {
		proofs := []safeio.PublicationProof{}
		for _, document := range original.Claude.Documents {
			if document.Before != nil {
				proofs = append(proofs, *document.Before)
			}
		}
		if !slices.Equal(proofs, m.ClaudeBefore) {
			return receipt{}, receipt{}, ErrConflict
		}
	} else if len(m.ClaudeBefore) != 0 {
		return receipt{}, receipt{}, ErrConflict
	}
	if original.Codex != nil {
		p := original.Codex.Document.Before
		if original.CodexProject != nil && !s.codexCanonicalNative() || original.CodexAdoption != nil ||
			(p == nil) != (m.CodexBefore == nil) ||
			p != nil && (*p != *m.CodexBefore || !s.codexDocument(p.Path)) ||
			m.CursorBefore != nil || m.DSHPatchBefore != nil || len(m.ClaudeBefore) != 0 {
			return receipt{}, receipt{}, ErrConflict
		}
	} else if m.CodexBefore != nil {
		return receipt{}, receipt{}, ErrConflict
	}
	if original.CodexProject != nil {
		p := original.CodexProject.Before
		if !s.machineCodexProject() || !machineCodexProjectMode(original.CodexProject.Spec.Mode) ||
			original.CodexProject.Spec.LegacySkillBase != s.codexProject.spec.LegacySkillBase ||
			len(original.CodexProject.Others) != 0 ||
			(p == nil) != (m.ProjectHook == nil) ||
			p != nil && (*p != *m.ProjectHook || !s.codexProjectDocument(p.Path)) ||
			m.CursorBefore != nil || m.DSHPatchBefore != nil || m.CodexBefore != nil && original.Codex == nil ||
			len(m.ClaudeBefore)+len(m.ZCodeBefore) != 0 {
			return receipt{}, receipt{}, ErrConflict
		}
	} else if m.ProjectHook != nil {
		return receipt{}, receipt{}, ErrConflict
	}
	if original.CodexAdoption != nil {
		if original.CodexProject == nil || original.Codex != nil ||
			len(before.Resources)+len(before.Links) != 0 || !slices.Equal(original.CodexAdoption.Before, m.CodexAdopted) ||
			!slices.Equal(original.CodexAdoption.Links, m.CodexAdoptedLinks) {
			return receipt{}, receipt{}, ErrConflict
		}
	} else if len(m.CodexAdopted)+len(m.CodexAdoptedLinks) != 0 {
		return receipt{}, receipt{}, ErrConflict
	}
	if original.ZCode != nil {
		proofs := []safeio.PublicationProof{}
		for _, document := range original.ZCode.Documents {
			if document.Before != nil {
				proofs = append(proofs, *document.Before)
			} else if document.Kind == "registry" && before.ZCode != nil {
				// The original intent recorded physical absence of the shared
				// registry. The old receipt still authenticates the package but
				// its former registry proof cannot describe the restored state.
				before.Resources = slices.DeleteFunc(before.Resources, func(proof safeio.PublicationProof) bool {
					return proof.Path == document.Path
				})
			}
		}
		if !slices.Equal(proofs, m.ZCodeBefore) || m.CursorBefore != nil || m.DSHPatchBefore != nil ||
			m.CodexBefore != nil || len(m.ClaudeBefore) != 0 {
			return receipt{}, receipt{}, ErrConflict
		}
		if original.ZCode.MissingCache {
			if !s.validZcodeSpec(before.ZCode, before.Source) {
				return receipt{}, receipt{}, ErrConflict
			}
			before.Resources = s.zcodeSharedProofs(before.Resources)
		}
	} else if len(m.ZCodeBefore) != 0 {
		return receipt{}, receipt{}, ErrConflict
	}
	for n := range before.Resources {
		if p := m.authoredBefore(before.Resources[n].Path); p != nil {
			before.Resources[n] = *p
		}
	}
	if p := m.RetiredRuntime; p != nil {
		if !s.runtimeRetirement(issued.Runtime, p.Path) || runtimeRecordShadow(before.Runtime) ||
			!slices.Contains(before.Resources, *p) || slices.ContainsFunc(issued.Resources, func(value safeio.PublicationProof) bool {
			return value.Path == p.Path
		}) {
			return receipt{}, receipt{}, ErrConflict
		}
	}
	if len(m.RetiredSkills) != 0 && (!s.machineConvertsMarketplaceFallback(before) ||
		issued.Claude == nil && issued.Codex == nil || !slices.Equal(m.RetiredSkills, s.machineRetiredMarketplaceSkills(before))) {
		return receipt{}, receipt{}, ErrConflict
	}
	tw, err := readWire(context.Background(), s.home, s.terminalPath(issued.TransactionID))
	if err != nil {
		return receipt{}, receipt{}, err
	}
	defer tw.close()
	terminal, err := s.decodeTerminal(tw.raw, issued.TransactionID, original, digest(iw.raw))
	if err != nil || !tw.present || terminal.Status != "committed" || terminal.ReceiptSHA256 != digest(m.IssuedAfter) || terminal.Revision != issued.Revision {
		return receipt{}, receipt{}, errors.Join(ErrConflict, err)
	}
	return issued, before, nil
}

func (s *selected) restoreLifecycleAdoption(ctx context.Context, m *machineRestore, issued receipt) (*codexAdoptionSpec, error) {
	if len(m.CodexAdoptedLinks) == 0 {
		return nil, nil
	}
	raw, err := s.home.ReadFile(s.intentPath(issued.TransactionID), maxMetadataBytes)
	if err != nil {
		return nil, err
	}
	i, err := s.decodeIntent(raw, issued.TransactionID)
	if err != nil || i.CodexAdoption == nil || !slices.Equal(i.CodexAdoption.Links, m.CodexAdoptedLinks) ||
		!slices.Equal(i.CodexAdoption.Before, m.CodexAdopted) {
		return nil, errors.Join(ErrConflict, err)
	}
	return i.CodexAdoption, nil
}

func (s *selected) decodeMachineRestoreReceipt(r receipt) (receipt, error) {
	issued, before, err := s.machineRestorePair(r.MachineRestore)
	if err != nil {
		return r, err
	}
	source := issued.Source
	if before.Revision > 0 {
		source = before.Source
	}
	if r.Format != receiptFormat || !s.validBinding(r.Binding) || r.Binding != issued.Binding || r.Revision != issued.Revision+1 || !idPattern.MatchString(r.TransactionID) || r.TransactionID == issued.TransactionID || r.Source != source || !sameMachineRuntimeRecord(r.Runtime, before.Runtime) || !sameMachineClaudeSpec(r.Claude, before.Claude) || !sameMachineCodexSpec(r.Codex, before.Codex) || !sameMachineCodexProjectSpec(r.CodexProject, before.CodexProject) || !sameMachineZcodeSpec(r.ZCode, before.ZCode) || !sameMachineDSHSpec(r.DSH, before.DSH) || r.CursorRetirement != nil || len(r.CodexProjects) != 0 || !slices.Equal(r.Links, before.Links) || !sameLifecycleModes(r.Lifecycle, before.Lifecycle) || len(r.Resources) != len(before.Resources) {
		return r, ErrConflict
	}
	wanted := map[string]safeio.PublicationProof{}
	for _, proof := range before.Resources {
		wanted[proof.Path] = proof
	}
	priorView := s.zcodeRecordView(before.Binding, before.Source, before.ZCode)
	seen := map[string]bool{}
	for _, proof := range r.Resources {
		old, ok := wanted[proof.Path]
		if !ok || seen[proof.Path] || !priorView.validProof(proof, proof.Path) || proof.SHA != old.SHA || proof.Mode != old.Mode {
			return r, ErrConflict
		}
		seen[proof.Path] = true
	}
	return r, nil
}

func (s *selected) decodeMachineRestoreIntent(i intent, id string) (intent, error) {
	if err := validateMachineMembership(i.MachineMembership); err != nil {
		return i, err
	}
	issued, before, err := s.machineRestorePair(i.MachineRestore)
	if err != nil {
		return i, err
	}
	if i.Format != operationFormat || !s.validBinding(i.Binding) || i.Binding != issued.Binding || i.ID != id || !idPattern.MatchString(id) || i.ID == issued.TransactionID || i.Revision != issued.Revision+1 || !validSource(i.Source) || i.PreviousReceiptSHA256 != digest(i.MachineRestore.IssuedAfter) || !sameMachineRuntimeRecord(i.Runtime, before.Runtime) || i.Cursor != nil || i.Claude != nil || i.Codex != nil || i.CodexProject != nil || i.CodexAdoption != nil || i.DSH != nil || i.ZCode != nil || len(i.ModeChanges) != 0 || !sameLifecycleModes(i.Lifecycle, before.Lifecycle) || len(i.Resources) != len(before.Resources) {
		return i, ErrConflict
	}
	for n, p := range before.Resources {
		r := i.Resources[n]
		if r.Path != p.Path || r.SHA256 != p.SHA || r.Mode != p.Mode {
			return i, ErrConflict
		}
	}
	return i, nil
}

func (s *selected) decodeMachineRestoreOperation(o operation) (operation, error) {
	issued, before, err := s.machineRestorePair(o.Proposal.MachineRestore)
	if err != nil {
		return o, err
	}
	publications := machineIssuedPublications(issued)
	if o.Format != operationFormat || !s.validBinding(o.Binding) || o.Binding != issued.Binding || !idPattern.MatchString(o.ID) || o.Revision != issued.Revision+1 || !validSource(o.Source) || !hashPattern.MatchString(o.IntentSHA256) || !slices.Contains([]string{"applying", "committed", "rolled-back", "recovery-required"}, o.Status) || string(o.PreviousReceipt) != string(o.Proposal.MachineRestore.IssuedAfter) || o.Proposal.TransactionID != o.ID || o.Proposal.Revision != o.Revision || o.Proposal.Binding != o.Binding || len(o.Entries) > len(publications) || len(o.ModeChanges) != 0 {
		return o, ErrConflict
	}
	if !validMachineRestoreLinks(o.LinkEntries, issued, before, o.Proposal.MachineRestore) {
		return o, ErrConflict
	}

	if o.Proposal.Format != receiptFormat || !sameMachineRuntimeRecord(o.Proposal.Runtime, before.Runtime) || !sameMachineClaudeSpec(o.Proposal.Claude, before.Claude) || !sameMachineCodexSpec(o.Proposal.Codex, before.Codex) || !sameMachineCodexProjectSpec(o.Proposal.CodexProject, before.CodexProject) || len(o.Proposal.CodexProjects) != 0 || !sameMachineZcodeSpec(o.Proposal.ZCode, before.ZCode) || !sameMachineDSHSpec(o.Proposal.DSH, before.DSH) || o.Proposal.CursorRetirement != nil || !slices.Equal(o.Proposal.Links, before.Links) || len(o.Directories) > 128 || !sameLifecycleModes(o.Proposal.Lifecycle, before.Lifecycle) {
		return o, ErrConflict
	}
	// A proposal is assembled incrementally before the terminal exists. Every
	// populated proof must already describe an exact recorded Before version.
	if o.Proposal.Source != issued.Source && before.Revision == 0 || before.Revision > 0 && o.Proposal.Source != before.Source || len(o.Proposal.Resources) > len(before.Resources) {
		return o, ErrConflict
	}
	wanted := map[string]safeio.PublicationProof{}
	old := map[string]safeio.PublicationProof{}
	for _, p := range before.Resources {
		wanted[p.Path] = p
	}
	for _, p := range publications {
		old[p.Path] = p
	}
	priorView := s.zcodeRecordView(before.Binding, before.Source, before.ZCode)
	seen := map[string]bool{}
	for _, p := range o.Proposal.Resources {
		w, ok := wanted[p.Path]
		if !ok || seen[p.Path] || !priorView.validProof(p, p.Path) || p.SHA != w.SHA || p.Mode != w.Mode {
			return o, ErrConflict
		}
		seen[p.Path] = true
	}
	proposal := map[string]safeio.PublicationProof{}
	for _, p := range o.Proposal.Resources {
		proposal[p.Path] = p
	}
	seen = map[string]bool{}
	for _, e := range o.Entries {
		prior, ok := old[e.Path]
		if !ok || seen[e.Path] || e.Retirement != nil {
			return o, ErrConflict
		}
		seen[e.Path] = true
		if e.Previous != nil && *e.Previous != prior {
			return o, ErrConflict
		}
		_, owned := wanted[e.Path]
		authored := o.Proposal.MachineRestore.authoredBefore(e.Path)
		restoringAuthored := authored != nil
		restoring := owned || restoringAuthored
		if restoring && (e.Previous == nil || e.Removal != nil) || !restoring && (e.Previous != nil || e.Current == nil) {
			return o, ErrConflict
		}
		if e.Current != nil {
			if !s.validProof(*e.Current, e.Path) {
				return o, ErrConflict
			}
			if restoringAuthored && !owned {
				if *e.Current != *authored {
					return o, ErrConflict
				}
			} else if w, exists := wanted[e.Path]; exists {
				if e.Previous == nil || e.Current.SHA != w.SHA || e.Current.Mode != w.Mode || proposal[e.Path] != *e.Current {
					return o, ErrConflict
				}
				if retiredSkillBacking(o.Proposal.MachineRestore.RetiredSkillLinks, e.Path) && *e.Current != w {
					return o, ErrConflict
				}
			} else if *e.Current != prior || e.Previous != nil {
				return o, ErrConflict
			}
		}
		if e.Removal != nil && (e.Current == nil || safeio.ValidateRemovalProof(*e.Removal) != nil || !removalMatchesPublication(*e.Removal, *e.Current) || e.Removal.Original != e.Path || e.Removal.MaxBytes != s.resourceLimit(e.Path)) {
			return o, ErrConflict
		}
	}
	for name, p := range proposal {
		issuedProof, wasIssued := old[name]
		if p == wanted[name] && (!wasIssued || issuedProof == p && (issued.ZCode != nil || retiredSkillBacking(o.Proposal.MachineRestore.RetiredSkillLinks, name))) {
			continue
		}
		matched := false
		for _, e := range o.Entries {
			if e.Path == name && e.Current != nil && *e.Current == p {
				matched = true
			}
		}
		if !matched {
			return o, ErrConflict
		}
	}
	return o, nil
}

func (s *selected) machineRestoreOperationIntent(o *operation, i intent) error {
	if i.MachineRestore == nil || o.Proposal.MachineRestore == nil || string(encode(i.MachineRestore)) != string(encode(o.Proposal.MachineRestore)) {
		return ErrConflict
	}
	if _, err := s.decodeMachineRestoreIntent(i, o.ID); err != nil {
		return err
	}
	if _, err := s.decodeMachineRestoreOperation(*o); err != nil {
		return err
	}
	if i.ID != o.ID || i.Revision != o.Revision || i.Binding != o.Binding || i.Source != o.Source || i.PreviousReceiptSHA256 != digest(o.PreviousReceipt) {
		return ErrConflict
	}
	return nil
}

func (s *selected) verifyMachineRestoreReceipt(ctx context.Context, r receipt) error {
	if _, err := s.decodeMachineRestoreReceipt(r); err != nil {
		return err
	}
	issued, _, err := s.machineRestorePair(r.MachineRestore)
	if err != nil {
		return err
	}
	beforeLinks := make(map[string]bool, len(r.Links))
	for _, proof := range append(slices.Clone(r.Links), r.MachineRestore.CodexAdoptedLinks...) {
		if err := s.target.CheckSymlink(ctx, proof); err != nil {
			return err
		}
		beforeLinks[proof.Path] = true
	}
	for _, proof := range issued.Links {
		if beforeLinks[proof.Path] {
			continue
		}
		if change := r.MachineRestore.copyToLinkAt(proof.Path); change != nil {
			if err := s.checkLifecycleCopyDirectory(ctx, r, proof.Path, proof.Path, change.BeforeDirectoryID); err != nil {
				return err
			}
		} else if _, err := s.target.EntryMode(ctx, proof.Path); !isMachineLinkAbsence(err) {
			return ErrRecovery
		}
	}

	present := map[string]bool{}
	for _, authored := range r.MachineRestore.authoredDocuments() {
		if err := s.target.CheckPublication(ctx, authored); err != nil {
			return err
		}
		present[authored.Path] = true
	}
	for _, proof := range r.Resources {
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return err
		}
		present[proof.Path] = true
	}
	for _, proof := range machineIssuedPublications(issued) {
		if !present[proof.Path] {
			selected, err := s.machineIssuedCopyProof(ctx, r.MachineRestore, proof)
			if err != nil {
				return err
			}
			if _, err := s.target.EntryKind(selected.Path); !errors.Is(err, fs.ErrNotExist) {
				return ErrRecovery
			}
		}
	}
	return s.checkRoots(ctx, false)
}

func (s *selected) postflightMachineRestore(ctx context.Context, o *operation) error {
	if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
		return err
	}
	if err := s.verifyMachineRestoreReceipt(ctx, o.Proposal); err != nil {
		return err
	}
	w, err := readWire(ctx, s.home, s.intentPath(o.ID))
	if err != nil {
		return err
	}
	defer w.close()
	i, err := s.decodeIntent(w.raw, o.ID)
	if err != nil || digest(w.raw) != o.IntentSHA256 {
		return errors.Join(ErrConflict, err)
	}
	return s.machineRestoreOperationIntent(o, i)
}

// A failed restoration may itself require recovery. Before its new terminal
// commits, restore the issued After conditionally rather than teaching the
// ordinary rollback to treat already removed files as a successful absence.
func (s *selected) rollbackMachineRestore(ctx context.Context, o *operation) error {
	if len(o.Proposal.MachineRestore.CopyToLink)+len(o.Proposal.MachineRestore.LinkToCopy)+len(o.Proposal.MachineRestore.RetiredSkillLinks) != 0 {
		return ErrRecovery
	}
	if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
		return err
	}
	view, err := s.selectRecovery(ctx, o)
	if err != nil {
		return err
	}
	defer view.close()
	if view.pending || view.terminalPresent && view.terminal.Status == "committed" {
		return ErrRecovery
	}
	if err := view.check(ctx, s); err != nil {
		return err
	}
	for n := len(o.Entries) - 1; n >= 0; n-- {
		if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
			return err
		}
		e := o.Entries[n]
		if e.Current == nil {
			continue
		}
		if e.Previous != nil {
			if s.target.CheckPublication(ctx, *e.Previous) == nil {
				continue
			}
			if err := s.target.CheckPublication(ctx, *e.Current); err != nil {
				return err
			}
			if err := s.target.RestorePreviousPublication(ctx, *e.Previous, e.Current); err != nil {
				return err
			}
		} else {
			if s.target.CheckPublication(ctx, *e.Current) == nil {
				continue
			}
			if e.Removal == nil {
				return ErrRecovery
			}
			if err := s.target.RecoverRemovalProof(ctx, *e.Removal); err != nil {
				return err
			}
			if _, err := s.target.EntryKind(e.Path); !errors.Is(err, fs.ErrNotExist) {
				return ErrRecovery
			}
			if err := s.target.RestorePreviousPublication(ctx, *e.Current, nil); err != nil {
				return err
			}
		}
	}
	for n := len(o.LinkEntries) - 1; n >= 0; n-- {
		link := o.LinkEntries[n]
		proof := link.Current
		if s.target.CheckSymlink(ctx, *proof) == nil {
			continue
		}
		replacement := proof
		if link.Previous != nil {
			replacement = link.Previous
		}
		if err := s.target.RestoreSymlink(ctx, proof, *replacement); err != nil {
			return err
		}
	}

	if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
		return err
	}
	if err := s.publishTerminal(ctx, o, "aborted", ""); err != nil {
		return err
	}
	o.Status = "rolled-back"
	if err := s.saveOperation(ctx, o); err != nil {
		return err
	}
	return s.cleanup(ctx, o, false)
}

func (r *transactionReferences) addMachineRestore(unit string, m *machineRestore) {
	for depth := 0; m != nil && depth < maxTransactions; depth++ {
		for _, proof := range m.authoredDocuments() {
			r.addPublication(proof)
		}
		for _, link := range m.CodexAdoptedLinks {
			r.addLink(link)
		}
		var issued, before receipt
		if strictjson.Decode(m.IssuedAfter, &issued) != nil {
			return
		}
		r.transactions[unit+"/"+issued.TransactionID] = true
		for _, p := range machineIssuedPublications(issued) {
			r.addPublication(p)
		}
		for _, p := range issued.Links {
			r.addLink(p)
		}
		if len(m.Before) == 0 || strictjson.Decode(m.Before, &before) != nil {
			return
		}
		r.transactions[unit+"/"+before.TransactionID] = true
		for _, p := range before.Resources {
			r.addPublication(p)
		}
		for _, p := range before.Links {
			r.addLink(p)
		}
		m = before.MachineRestore
	}
}

// checkMachineRestoreNamespace retains the original directory and immutable
// intent fences at every transition. It never treats a known path as authority
// to clear an unknown peer, including when resuming a partial restoration.
func (s *selected) checkMachineRestoreNamespace(ctx context.Context, o *operation) error {
	if s.options.machineMembership != nil {
		if err := s.options.machineMembership.check(ctx); err != nil {
			return err
		}
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	w, err := readWire(ctx, s.home, s.intentPath(o.ID))
	if err != nil {
		return err
	}
	defer w.close()
	i, err := s.decodeIntent(w.raw, o.ID)
	if err != nil || digest(w.raw) != o.IntentSHA256 {
		return errors.Join(ErrConflict, err)
	}
	if err := s.machineRestoreOperationIntent(o, i); err != nil {
		return err
	}
	return s.checkDirectories(ctx, o, true)
}

// checkMachineRestoreProgress accepts only the issued After or the exact
// partially restored versions/removals recorded by this forward operation.
// Rechecking an ordinary receipt alone would reject our own partial work;
// skipping the check would admit new foreign inputs on retry.
func (s *selected) checkMachineRestoreProgress(ctx context.Context, o *operation) error {
	if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
		return err
	}
	issued, before, err := s.machineRestorePair(o.Proposal.MachineRestore)
	if err != nil {
		return err
	}
	if err := s.checkMachineLinkRemovals(ctx, o, issued, before); err != nil {
		return err
	}
	publications := machineIssuedPublications(issued)
	for _, proof := range before.Resources {
		if slices.Contains(o.Proposal.MachineRestore.RetiredSkills, proof) {
			if err := s.checkMachineRetiredRuntime(ctx, proof); err != nil {
				return err
			}
			continue
		}
		if retired := o.Proposal.MachineRestore.RetiredRuntime; retired != nil && *retired == proof {
			if err := s.checkMachineRetiredRuntime(ctx, proof); err != nil {
				return err
			}
			continue
		}
		if !slices.ContainsFunc(publications, func(after safeio.PublicationProof) bool { return after.Path == proof.Path }) {
			selected, err := s.modePriorProof(ctx, &operation{ModeChanges: o.Proposal.MachineRestore.CopyToLink}, proof)
			if err != nil {
				return err
			}
			if err := s.target.CheckPublication(ctx, selected); err != nil {
				return err
			}
		}
	}

	entries := map[string]entry{}
	for _, e := range o.Entries {
		entries[e.Path] = e
	}
	for _, proof := range publications {
		e, recorded := entries[proof.Path]
		if !recorded || e.Current == nil {
			if err := s.target.CheckPublication(ctx, proof); err != nil {
				return err
			}
			continue
		}
		if e.Previous != nil {
			if err := s.target.CheckPublication(ctx, *e.Current); err != nil {
				if s.options.machineMembership == nil || s.target.CheckPublication(ctx, *e.Previous) != nil || s.target.CheckPublicationFile(ctx, *e.Current, e.Current.Anchor) != nil {
					return err
				}
			}
			continue
		}
		if e.Removal == nil {
			if err := s.target.CheckPublication(ctx, proof); err != nil {
				return err
			}
			continue
		}
		selected, err := s.machineIssuedCopyProof(ctx, o.Proposal.MachineRestore, proof)
		if err != nil {
			return err
		}
		if s.target.CheckPublication(ctx, selected) == nil {
			continue
		}
		if _, err := s.target.EntryKind(selected.Path); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrRecovery, err)
		}
		if err := s.target.CheckPublicationFile(ctx, selected, selected.Anchor); err != nil {
			return err
		}
	}
	return nil
}

func machineIssuedPublications(issued receipt) []safeio.PublicationProof {
	if issued.CursorRetirement != nil {
		return append(slices.Clone(issued.Resources), *issued.CursorRetirement)
	}
	return issued.Resources
}

// Prepared removals can leave one exact private quarantine before moving the
// public file. Only its retained native directory identity is a known name;
// SafeIO still validates its receipt and every member before recovery.
func (s *selected) allowMachineRestoreRemovals(ctx context.Context, o *operation, directory, selectedDirectory string, allowed map[string]bool) error {
	for _, e := range o.Entries {
		if e.Removal == nil || path.Dir(e.Removal.PrivatePath) != directory {
			continue
		}
		name := path.Join(selectedDirectory, path.Base(e.Removal.PrivatePath))
		selected, err := s.target.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if recoveryInputMissing(err) {
			continue
		}
		if err != nil {
			return err
		}
		facts, factsErr := selected.Facts()
		checkErr := selected.CheckDirectory(ctx, s.target, name)
		closeErr := selected.Close()
		if factsErr != nil || checkErr != nil || closeErr != nil || facts.Kind != "directory" || facts.NativeID != e.Removal.DirectoryID {
			return errors.Join(ErrRecovery, factsErr, checkErr, closeErr)
		}
		allowed[path.Base(name)] = true
	}
	return nil
}

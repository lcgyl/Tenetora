package installunit

import (
	"context"
	"errors"
	"io/fs"
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// recoveryView is a request-local read-only selection. Mutable operation state
// never supplies a terminal decision or grants authority to clean an anchor.
type recoveryView struct {
	current                               receipt
	currentRaw                            []byte
	currentWire, terminalWire, intentWire *wire
	floorWire, floorIntentWire            *wire
	terminal                              terminal
	terminalPresent, pending              bool
	floor                                 terminal
	intent                                intent
}

func (v *recoveryView) close() {
	if v != nil {
		v.currentWire.close()
		v.terminalWire.close()
		v.intentWire.close()
		v.floorWire.close()
		v.floorIntentWire.close()
	}
}
func (v *recoveryView) check(ctx context.Context, s *selected) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, value := range []struct {
		wire *wire
		path string
	}{{v.currentWire, s.currentPath}, {v.terminalWire, s.terminalPath(v.terminal.ID)}, {v.intentWire, s.intentPath(v.terminal.ID)}, {v.floorWire, s.terminalPath(v.floor.ID)}, {v.floorIntentWire, s.intentPath(v.floor.ID)}} {
		if value.wire != nil && value.wire.version != nil {
			if err := value.wire.version.Check(ctx, s.home, value.path); err != nil {
				return err
			}
		}
	}
	if v.currentWire != nil && !v.currentWire.present {
		if _, err := s.home.EntryKind(s.currentPath); !errors.Is(err, fs.ErrNotExist) {
			return ErrRecovery
		}
	}
	return s.checkRoots(ctx, false)
}

func (s *selected) decodeIntent(raw []byte, id string) (intent, error) {
	if s.legacyCodexIntent(raw) {
		return s.options.codexProjectLayout.Legacy.old.decodeIntent(raw, id)
	}
	var i intent
	if strictjson.Decode(raw, &i) != nil || s.validateRuntimeRecord(i.Runtime) != nil || validateMachineMembership(i.MachineMembership) != nil {
		return i, ErrConflict
	}
	if i.MachineRestore != nil {
		return s.decodeMachineRestoreIntent(i, id)
	}
	s = s.zcodeRecordView(i.Binding, i.Source, zcodeIntentSpec(i.ZCode))
	s = s.runtimeRecordView(i.Runtime).marketplaceIntentRecordView(i)
	if i.Format != operationFormat || !s.validBinding(i.Binding) || i.ID != id || !idPattern.MatchString(i.ID) || i.Revision == 0 || !validSource(i.Source) || (!nativeGlobal(s.options.Tool, s.options.Scope) && len(i.Resources) != len(s.resources)) || i.PreviousReceiptSHA256 != "" && !hashPattern.MatchString(i.PreviousReceiptSHA256) {
		return i, ErrConflict
	}
	if err := s.validateCodexAdoption(i); err != nil {
		return i, err
	}
	if err := s.validateLifecycleIntent(i); err != nil {
		return i, err
	}
	if err := s.validateDSHIntent(i); err != nil {
		return i, err
	}
	if err := s.validateZcodeIntent(i); err != nil {
		return i, err
	}
	if err := s.validateCodexIntent(i); err != nil {
		return i, err
	}
	if err := s.validateClaudeIntent(i); err != nil {
		return i, err
	}
	if !nativeGlobal(s.options.Tool, s.options.Scope) && i.Lifecycle == nil && s.lifecycleBase() == "" {
		for n, r := range i.Resources {
			if r.Path != s.resources[n].Path || !hashPattern.MatchString(r.SHA256) || !s.resourceMode(r.Path, r.Mode) {
				return i, ErrConflict
			}
		}
	}
	if err := s.validateCursorIntent(i); err != nil {
		return i, err
	}
	if runtime.GOOS == "windows" {
		if err := s.windowsIntentShape(i); err != nil {
			return i, err
		}
	}
	return i, nil
}
func (s *selected) decodeTerminal(raw []byte, id string, i intent, intentSHA string) (terminal, error) {
	var t terminal
	if strictjson.Decode(raw, &t) != nil || t.Format != terminalFormat || t.Binding != i.Binding || t.ID != id || t.ID != i.ID || t.Revision != i.Revision || t.IntentSHA256 != intentSHA || t.Status != "committed" && t.Status != "aborted" || t.Status == "committed" && !hashPattern.MatchString(t.ReceiptSHA256) || t.Status == "aborted" && t.ReceiptSHA256 != "" {
		return t, ErrConflict
	}
	return t, nil
}

func (s *selected) operationIntent(o *operation, i intent) error {
	if i.MachineRestore != nil || o.Proposal.MachineRestore != nil {
		return s.machineRestoreOperationIntent(o, i)
	}
	s = s.zcodeRecordView(i.Binding, i.Source, zcodeIntentSpec(i.ZCode))
	if string(encode(i.Runtime)) != string(encode(o.Proposal.Runtime)) {
		return ErrConflict
	}
	s = s.runtimeRecordView(i.Runtime).marketplaceIntentRecordView(i)
	if i.CodexProject == nil && s.options.codexProjectLayout != nil && s.options.codexProjectLayout.Legacy != nil {
		return s.options.codexProjectLayout.Legacy.old.operationIntent(o, i)
	}
	if err := s.validateCodexProjectOperation(o, i); err != nil {
		return err
	}
	if err := s.validateLifecycleOperation(o, i); err != nil {
		return err
	}
	if err := s.validateDSHIntent(i); err != nil {
		return err
	}
	if (i.DSH == nil) != (o.Proposal.DSH == nil) || i.DSH != nil && i.DSH.Spec != *o.Proposal.DSH {
		return ErrConflict
	}
	if err := s.validateZcodeIntent(i); err != nil {
		return err
	}
	if err := s.validateCodexIntent(i); err != nil {
		return err
	}
	if err := s.validateClaudeIntent(i); err != nil {
		return err
	}
	if err := s.validateCursorIntent(i); err != nil {
		return err
	}
	if _, err := s.decodeOperation(encode(o)); err != nil {
		return err
	}
	if i.ID != o.ID || i.Revision != o.Revision || i.Binding != o.Binding || i.Source != o.Source || i.PreviousReceiptSHA256 != optionalDigest(o.PreviousReceipt) {
		return ErrConflict
	}
	if (i.Claude == nil) != (o.Proposal.Claude == nil) || i.Claude != nil && i.Claude.Spec != *o.Proposal.Claude {
		return ErrConflict
	}
	if (i.Codex == nil) != (o.Proposal.Codex == nil) || i.Codex != nil && i.Codex.Spec != *o.Proposal.Codex {
		return ErrConflict
	}
	if (i.ZCode == nil) != (o.Proposal.ZCode == nil) || i.ZCode != nil && i.ZCode.Spec != *o.Proposal.ZCode {
		return ErrConflict
	}

	prior := map[string]safeio.PublicationProof{}
	if len(o.PreviousReceipt) > 0 {
		r, err := s.decodeReceipt(o.PreviousReceipt)
		if err != nil {
			return err
		}
		previous := r.Resources
		if i.ZCode != nil && i.ZCode.MissingCache {
			if !s.validZcodeSpec(r.ZCode, r.Source) {
				return ErrConflict
			}
			previous = s.zcodeSharedProofs(previous)
		}
		for _, p := range previous {
			prior[p.Path] = p
		}
	}
	if i.CodexProject != nil {
		for _, p := range i.CodexProject.Others {
			if p.Before != nil {
				prior[p.Spec.Path] = *p.Before
			}
		}
	}
	if i.CodexAdoption != nil {
		for _, p := range i.CodexAdoption.Before {
			prior[p.Path] = p
		}
	}
	desired := map[string]resource{}
	for _, r := range i.Resources {
		desired[r.Path] = r
	}
	retiredPath := ""
	if i.Cursor != nil && i.Cursor.RetiredDocument != nil {
		retired := *i.Cursor.RetiredDocument
		desired[retired.Path] = retired
		retiredPath = retired.Path
	}
	if retiredPath == "" && o.Proposal.CursorRetirement != nil {
		return ErrConflict
	}
	if p := o.Proposal.CursorRetirement; p != nil {
		r := desired[retiredPath]
		if !s.validProof(*p, retiredPath) || p.SHA != r.SHA256 || p.Mode != r.Mode {
			return ErrConflict
		}
		matched := 0
		for _, e := range o.Entries {
			if e.Path == retiredPath && e.Current != nil && *e.Current == *p {
				matched++
			}
		}
		if matched != 1 {
			return ErrConflict
		}
	}
	proposal := map[string]safeio.PublicationProof{}
	for _, p := range o.Proposal.Resources {
		if !s.validProof(p, p.Path) {
			return ErrConflict
		}
		if p.Path == retiredPath {
			return ErrConflict
		}
		if _, ok := proposal[p.Path]; ok {
			return ErrConflict
		}
		proposal[p.Path] = p
	}
	for _, e := range o.Entries {
		p, present := prior[e.Path]
		if before, shared := s.sharedBefore(i, e.Path); shared {
			if (before == nil) != (e.Previous == nil) || before != nil && *before != *e.Previous {
				return ErrConflict
			}
		} else if present && (e.Previous == nil || *e.Previous != p) || !present && e.Previous != nil {
			return ErrConflict
		}
		if e.Retirement != nil {
			retiring := s.runtimeRetirement(i.Runtime, e.Path) || i.Claude != nil && s.claudeLoosePath(e.Path) || i.Codex != nil && s.codexLoosePath(e.Path)
			if !retiring || !present || e.Previous == nil || *e.Previous != p || e.Current != nil {
				return ErrConflict
			}
		}
		if e.Current != nil {
			if e.Path == retiredPath && (o.Proposal.CursorRetirement == nil || *o.Proposal.CursorRetirement != *e.Current) {
				return ErrConflict
			}
			r := desired[e.Path]
			if e.Current.SHA != r.SHA256 || e.Current.Mode != r.Mode || e.Path != retiredPath && proposal[e.Path] != *e.Current {
				return ErrConflict
			}
		}
	}
	return nil
}

func (s *selected) selectRecovery(ctx context.Context, o *operation) (view *recoveryView, returned error) {
	v := &recoveryView{}
	defer func() {
		if returned != nil {
			v.close()
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var err error
	v.intentWire, err = readWire(ctx, s.home, s.intentPath(o.ID))
	if err != nil {
		return nil, err
	}
	i, err := s.decodeIntent(v.intentWire.raw, o.ID)
	if err != nil || digest(v.intentWire.raw) != o.IntentSHA256 {
		return nil, ErrConflict
	}
	if err := s.operationIntent(o, i); err != nil {
		return nil, err
	}
	v.intent = i
	v.terminal = terminal{ID: o.ID}
	v.terminalWire, err = readWire(ctx, s.home, s.terminalPath(o.ID))
	if err != nil {
		return nil, err
	}
	v.terminalPresent = v.terminalWire.present
	if v.terminalPresent {
		v.terminal, err = s.decodeTerminal(v.terminalWire.raw, o.ID, i, o.IntentSHA256)
		if err != nil {
			return nil, err
		}
	}
	v.floor, err = s.floor(ctx)
	if err != nil {
		return nil, err
	}
	if v.floor.ID != "" && v.floor.ID != o.ID {
		v.floorWire, err = readWire(ctx, s.home, s.terminalPath(v.floor.ID))
		if err != nil {
			return nil, err
		}
		v.floorIntentWire, err = readWire(ctx, s.home, s.intentPath(v.floor.ID))
		if err != nil {
			return nil, err
		}
		floorIntent, err := s.decodeIntent(v.floorIntentWire.raw, v.floor.ID)
		if err != nil {
			return nil, err
		}
		floorTerminal, err := s.decodeTerminal(v.floorWire.raw, v.floor.ID, floorIntent, digest(v.floorIntentWire.raw))
		if err != nil || floorTerminal != v.floor {
			return nil, ErrRecovery
		}
	}
	v.currentWire, err = readWire(ctx, s.home, s.currentPath)
	if errors.Is(err, safeio.ErrFixedPending) {
		v.pending = true
	} else if err != nil {
		return nil, err
	} else {
		v.currentRaw = v.currentWire.raw
	}
	var prior receipt
	if len(o.PreviousReceipt) > 0 {
		prior, err = s.decodeReceipt(o.PreviousReceipt)
		if err != nil {
			return nil, err
		}
	}
	if v.terminalPresent && v.terminal.Status == "committed" {
		if o.Status == "rolled-back" || v.floor.ID != o.ID || v.floor.Revision != o.Revision || v.floor.ReceiptSHA256 != digest(encode(o.Proposal)) || v.terminal.ReceiptSHA256 != v.floor.ReceiptSHA256 {
			return nil, ErrRecovery
		}
		v.current, err = s.decodeReceipt(encode(o.Proposal))
		if err != nil {
			return nil, err
		}
		if !v.pending && digest(v.currentRaw) != v.floor.ReceiptSHA256 {
			return nil, ErrRecovery
		}
		if err := s.verifyReceiptState(ctx, v.current, dshOperationPublications(o), s.options.Action == "update" && s.zcode != nil && s.zcode.spec == nil); err != nil {
			return nil, err
		}
	} else {
		if o.Status == "committed" || o.Status == "rolled-back" && !v.terminalPresent {
			return nil, ErrRecovery
		}
		if v.floor.Revision != prior.Revision || prior.Revision > 0 && (v.floor.ID != prior.TransactionID || v.floor.ReceiptSHA256 != digest(o.PreviousReceipt)) {
			return nil, ErrRecovery
		}
		v.current = prior
		if !v.pending && (v.currentWire.present != (len(o.PreviousReceipt) > 0) || string(v.currentRaw) != string(o.PreviousReceipt)) {
			return nil, ErrRecovery
		}
		if err := s.checkCodexAdoptionBefore(ctx, i); err != nil {
			return nil, err
		}
		if err := s.validateDSHBefore(ctx, i, prior); err != nil {
			return nil, err
		}
		if err := s.validateCursorBefore(ctx, i, prior); err != nil {
			return nil, err
		}
		if err := s.validateClaudeBefore(ctx, i); err != nil {
			return nil, err
		}
		if err := s.validateCodexProjectBefore(ctx, i); err != nil {
			return nil, err
		}
		if err := s.validateCodexBefore(ctx, i); err != nil {
			return nil, err
		}
		if err := s.validateZcodeBefore(ctx, i); err != nil {
			return nil, err
		}
		// A rollback can restore the original names only while the selected
		// prior bytes remain in their exact retained anchors. Loss/corruption of
		// those bytes cannot authorize discarding the only newer public version.
		if err := s.verifyLifecycleChangesBefore(ctx, o, i.CodexAdoption); err != nil {
			return nil, err
		}
		previous := prior.Resources
		if i.ZCode != nil && i.ZCode.MissingCache {
			previous = s.zcodeSharedProofs(previous)
		}
		for _, p := range previous {
			if _, shared := s.sharedBefore(i, p.Path); shared {
				continue
			}
			selectedProof, err := s.modePriorProof(ctx, o, p)
			if err != nil {
				return nil, err
			}
			if o.Proposal.MachineRestore != nil {
				selectedProof, err = s.machineIssuedCopyProof(ctx, o.Proposal.MachineRestore, selectedProof)
				if err != nil {
					return nil, err
				}
			}
			if runtime.GOOS == "windows" {
				if err := s.verifyWindowsPrivateProofFile(ctx, selectedProof, selectedProof.Anchor); err != nil {
					return nil, err
				}
				continue
			}
			if err := s.target.CheckPublicationFile(ctx, selectedProof, selectedProof.Anchor); err != nil {
				return nil, err
			}
			raw, err := s.target.ReadFile(selectedProof.Anchor, s.resourceLimit(p.Path))
			mode, e := s.target.EntryKind(selectedProof.Anchor)
			if err != nil || e != nil || digest(raw) != p.SHA || mode.Perm() != fs.FileMode(p.Mode) {
				return nil, ErrRecovery
			}
		}
		if o.Status == "rolled-back" {
			if v.pending {
				return nil, ErrRecovery
			}
			if len(o.PreviousReceipt) > 0 {
				if err := s.verifyReceiptState(ctx, prior, dshOperationPublications(o), s.options.Action == "update"); err != nil {
					return nil, err
				}
			}
		}
	}
	return v, nil
}

func (v *recoveryView) protects(candidate safeio.PublicationProof) bool {
	protected := func(live safeio.PublicationProof) bool {
		return candidate.Anchor == live.Anchor || candidate.ParentID == live.ParentID && candidate.FileID == live.FileID
	}
	if slices.ContainsFunc(v.current.Resources, protected) {
		return true
	}
	if restored := v.current.MachineRestore; restored != nil {
		return slices.ContainsFunc(restored.authoredDocuments(), protected)
	}
	return false
}

func (s *selected) cleanupCandidates(ctx context.Context, o *operation, committed bool) (*recoveryView, []safeio.PublicationProof, error) {
	v, err := s.selectRecovery(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	if v.pending || !v.terminalPresent || committed != (v.terminal.Status == "committed") {
		v.close()
		return nil, nil, ErrRecovery
	}
	if !committed && len(o.PreviousReceipt) > 0 {
		if err := s.verifyReceiptWithDSHExtras(ctx, v.current, dshOperationPublications(o)); err != nil {
			v.close()
			return nil, nil, err
		}
	}
	proofs := []safeio.PublicationProof{}
	for _, e := range o.Entries {
		p := e.Current
		if committed {
			p = e.Previous
			if o.Proposal.MachineRestore != nil && e.Previous == nil && e.Removal != nil {
				p = e.Current
			}
		}
		if !committed && o.Proposal.MachineRestore != nil && e.Previous == nil && e.Removal != nil {
			p = nil
		}
		if committed && v.intent.MachineMembership == nil && e.Current != nil && v.current.CursorRetirement != nil && *e.Current == *v.current.CursorRetirement {
			if v.protects(*e.Current) {
				v.close()
				return nil, nil, ErrRecovery
			}
			proofs = append(proofs, *e.Current)
		}
		if p != nil {
			if committed && v.intent.MachineMembership != nil {
				if restored := v.current.MachineRestore; restored != nil && e.Current != nil &&
					*p == *e.Current && slices.Contains(restored.CodexAdopted, *p) {
					continue
				}
				if retiredSkillBacking(o.ModeChanges, p.Path) {
					continue
				}
				if e.Retirement != nil && (s.runtimeRetirement(v.intent.Runtime, p.Path) ||
					v.intent.Claude != nil && s.claudeLoosePath(p.Path) || v.intent.Codex != nil && s.codexLoosePath(p.Path)) {
					continue
				}
				if before, shared := s.sharedBefore(v.intent, p.Path); shared && before != nil && *p == *before {
					continue
				}
			}
			if v.protects(*p) {
				v.close()
				return nil, nil, ErrRecovery
			}
			proof := s.modeCleanupProof(ctx, o, *p)
			if restore := o.Proposal.MachineRestore; restore != nil {
				proof, err = s.machineIssuedCopyProof(ctx, restore, proof)
				if err != nil {
					v.close()
					return nil, nil, err
				}
			}
			proofs = append(proofs, proof)
		}
	}
	return v, proofs, nil
}

package installunit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (p *MachineParticipant) beginCompensation(ctx context.Context) (*operation, error) {
	if p.options.machineMembership != nil {
		if err := p.options.machineMembership.check(ctx); err != nil {
			return nil, err
		}
	}
	s := p.active
	previous, err := s.readOperation(ctx)
	if err != nil {
		return nil, err
	}
	if previous == nil || previous.ID != p.after.TransactionID {
		if previous != nil {
			previous.wire.close()
		}
		return nil, ErrRecovery
	}
	defer func() { previous.wire.close() }()
	if err := s.maintainTransactions(ctx, previous, p.after, p.afterWire.raw); err != nil {
		return nil, err
	}
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir+"/transactions", maxTransactions)
	if err != nil || len(entries) >= maxTransactions {
		return nil, errors.Join(ErrRecovery, err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	restore := &machineRestore{Format: machineRestoreFormat, IssuedAfter: slices.Clone(p.afterWire.raw), Before: slices.Clone(p.before.CurrentReceipt)}
	if len(previous.ModeChanges) != 0 {
		if validMachineCopyToLink(previous.ModeChanges) {
			restore.CopyToLink = slices.Clone(previous.ModeChanges)
		} else if validMachineLinkToCopy(previous.ModeChanges, p.after) {
			restore.LinkToCopy = slices.Clone(previous.ModeChanges)
		} else if s.machineConvertsMarketplaceFallback(p.current) && validMachineRetiredSkillLinks(previous.ModeChanges, p.current) {
			restore.RetiredSkillLinks = slices.Clone(previous.ModeChanges)
		} else {
			return nil, ErrUnsupported
		}
		raw, err := s.home.ReadFile(s.intentPath(previous.ID), maxMetadataBytes)
		if err != nil || digest(raw) != previous.IntentSHA256 {
			return nil, errors.Join(ErrRecovery, err)
		}
		i, err := s.decodeIntent(raw, previous.ID)
		if err != nil {
			return nil, err
		}
		if err := s.verifyLifecycleChangesBefore(ctx, previous, i.CodexAdoption); err != nil {
			return nil, err
		}
	}
	if s.machineConvertsMarketplaceFallback(p.current) && (p.after.Claude != nil || p.after.Codex != nil) {
		restore.RetiredSkills = s.machineRetiredMarketplaceSkills(p.current)
	}
	if p.before.CursorBefore != nil || p.before.DSHPatchBefore != nil || p.after.Claude != nil || p.after.Codex != nil || p.after.ZCode != nil || p.after.CodexProject != nil {
		w, err := readWire(ctx, s.home, s.intentPath(previous.ID))
		if err != nil {
			return nil, err
		}
		defer w.close()
		issued, err := s.decodeIntent(w.raw, previous.ID)
		if err != nil || digest(w.raw) != previous.IntentSHA256 {
			return nil, errors.Join(ErrRecovery, err)
		}
		if p.before.CursorBefore != nil {
			if issued.Cursor == nil || !p.before.CursorBefore.matches(issued.Cursor.Before) {
				return nil, ErrRecovery
			}
			restore.CursorBefore = issued.Cursor.Before
		} else if p.before.DSHPatchBefore != nil {
			if issued.DSH == nil || !p.before.DSHPatchBefore.matches(issued.DSH.Before) {
				return nil, ErrRecovery
			}
			restore.DSHPatchBefore = issued.DSH.Before
		} else if p.after.Claude != nil {
			if !s.machineClaudeIssued(issued.Claude, p.before) {
				return nil, ErrRecovery
			}
			for _, document := range issued.Claude.Documents {
				if document.Before != nil {
					restore.ClaudeBefore = append(restore.ClaudeBefore, *document.Before)
				}
			}
		} else if p.after.Codex != nil {
			if !s.machineCodexIssued(issued.Codex, p.before) || issued.CodexAdoption != nil {
				return nil, ErrRecovery
			}
			restore.CodexBefore = issued.Codex.Document.Before
			if p.after.CodexProject != nil {
				if !s.machineCodexProjectIssued(issued.CodexProject, p.before) {
					return nil, ErrRecovery
				}
				restore.ProjectHook = issued.CodexProject.Before
			} else if issued.CodexProject != nil {
				return nil, ErrRecovery
			}
		} else if p.after.CodexProject != nil {
			if !s.machineCodexProjectIssued(issued.CodexProject, p.before) || !machineCodexAdoptionIssued(issued.CodexAdoption, p.before.CodexAdoption) {
				return nil, ErrRecovery
			}
			restore.ProjectHook = issued.CodexProject.Before
			if issued.CodexAdoption != nil {
				restore.CodexAdopted = slices.Clone(issued.CodexAdoption.Before)
				restore.CodexAdoptedLinks = slices.Clone(issued.CodexAdoption.Links)
			}
		} else {
			if !s.machineZcodeIssued(issued.ZCode, p.before) {
				return nil, ErrRecovery
			}
			for _, document := range issued.ZCode.Documents {
				if document.Before != nil {
					restore.ZCodeBefore = append(restore.ZCodeBefore, *document.Before)
				}
			}
		}
	}
	source := p.after.Source
	if p.current.Revision > 0 {
		source = p.current.Source
	}
	proposal := receipt{Format: receiptFormat, Binding: s.binding, Revision: p.after.Revision + 1, TransactionID: id, Source: source, Resources: []safeio.PublicationProof{},
		Runtime: p.current.Runtime, DSH: p.current.DSH, Claude: p.current.Claude, Codex: p.current.Codex, ZCode: p.current.ZCode,
		CodexProject: p.current.CodexProject, Lifecycle: p.current.Lifecycle, Links: slices.Clone(p.current.Links), MachineRestore: restore}
	o := &operation{Format: operationFormat, Binding: s.binding, ID: id, Revision: proposal.Revision, Status: "applying", Source: s.sourceIdentity(), PreviousReceipt: slices.Clone(p.afterWire.raw), Proposal: proposal, Directories: slices.Clone(previous.Directories), Entries: []entry{}}
	resources := []resource{}
	for _, input := range p.inputs {
		resources = append(resources, resource{Path: input.proof.Path, SHA256: input.proof.SHA, Mode: input.proof.Mode, Content: slices.Clone(input.raw)})
		if (s.zcode != nil || retiredSkillBacking(restore.RetiredSkillLinks, input.proof.Path)) && slices.Contains(p.after.Resources, input.proof) {
			o.Proposal.Resources = append(o.Proposal.Resources, input.proof)
			continue
		}
		if !slices.ContainsFunc(p.after.Resources, func(after safeio.PublicationProof) bool { return after.Path == input.proof.Path }) {
			if slices.Contains(restore.RetiredSkills, input.proof) {
				if err := s.checkMachineRetiredRuntime(ctx, input.proof); err != nil {
					return nil, err
				}
				o.Proposal.Resources = append(o.Proposal.Resources, input.proof)
				continue
			}
			if s.options.MachineRoleDemotion && s.runtimeRetirement(p.after.Runtime, input.proof.Path) {
				if err := s.checkMachineRetiredRuntime(ctx, input.proof); err != nil {
					return nil, err
				}
				restore.RetiredRuntime = &input.proof
				o.Proposal.Resources = append(o.Proposal.Resources, input.proof)
				continue
			}
			if input.version != nil && !restore.copyToLinkProofName(input.proof.Path) {
				if err := input.version.Check(ctx, p.observed.target, input.proof.Path); err != nil {
					return nil, err
				}
			}
			selected, err := s.modePriorProof(ctx, previous, input.proof)
			if err != nil {
				return nil, err
			}
			if err := s.target.CheckPublication(ctx, selected); err != nil {
				return nil, err
			}
			o.Proposal.Resources = append(o.Proposal.Resources, input.proof)
		}
	}
	for n, prior := range p.current.Resources {
		if before := restore.authoredBefore(prior.Path); before != nil {
			resources = slices.Insert(resources, n, resource{Path: before.Path, SHA256: before.SHA, Mode: before.Mode})
		}
	}
	i := intent{MachineMembership: machineMembershipFacts(p.options), Format: operationFormat, Binding: s.binding, ID: id, Revision: o.Revision, Source: o.Source, PreviousReceiptSHA256: digest(o.PreviousReceipt), Resources: resources, Runtime: p.current.Runtime, Lifecycle: p.current.Lifecycle, MachineRestore: restore}
	raw := encode(i)
	if len(raw) > maxMetadataBytes {
		return nil, ErrConflict
	}
	if _, err := s.decodeMachineRestoreIntent(i, id); err != nil {
		return nil, err
	}
	if err := s.home.EnsureDirectory(ctx, path.Dir(s.intentPath(id))); err != nil {
		return nil, err
	}
	if err := s.home.PublishModeContext(ctx, s.intentPath(id), raw, 0600); err != nil {
		return nil, err
	}
	if err := s.home.ConfirmFileDurable(ctx, s.intentPath(id), digest(raw), maxMetadataBytes); err != nil {
		return nil, err
	}
	o.IntentSHA256 = digest(raw)
	o.wire = previous.wire
	previous.wire = nil
	// Retain the issued operation before any conditional target write. A
	// failed save stays attached to this handle for exact in-process retry.
	p.compensation = o
	if err := s.saveOperation(ctx, o); err != nil {
		return o, err
	}
	return o, checkpoint(ctx, s.options, "machine-compensation-prepared")
}

func (p *MachineParticipant) compensateFiles(ctx context.Context, o *operation) error {
	if err := p.compensateLinks(ctx, o); err != nil {
		return err
	}
	s := p.active
	if changes := o.Proposal.MachineRestore.CopyToLink; len(changes) != 0 {
		if err := s.verifyLifecycleChangesBefore(ctx, &operation{PreviousReceipt: o.Proposal.MachineRestore.Before, ModeChanges: changes}, nil); err != nil {
			return err
		}
		if err := s.restoreLifecycleConversions(ctx, &operation{ModeChanges: changes}); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "machine-compensation-after-mode-restoration"); err != nil {
			return err
		}
	}
	wanted := map[string]machineInput{}
	for _, input := range p.inputs {
		wanted[input.proof.Path] = input
	}
	for _, issued := range machineIssuedPublications(p.after) {
		if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
			return err
		}
		if change := o.Proposal.MachineRestore.linkToCopyAt(path.Dir(issued.Path)); change != nil {
			where, err := s.machineCopyNamespace(ctx, o.Proposal.MachineRestore, change.Path)
			if err != nil {
				return err
			}
			if where == change.AfterQuarantine {
				// The directory can only move after its publications were
				// removed and recorded. Progress verification checked both.
				continue
			}
		}
		if before := o.Proposal.MachineRestore.authoredBefore(issued.Path); before != nil {
			if s.options.MachineRoleDemotion && s.cursorHooks(issued.Path) && s.target.CheckPublication(ctx, *before) != nil {
				present, err := s.peerRuntimeConfigured(ctx)
				if err != nil || present {
					return errors.Join(ErrRecovery, err)
				}
			}
			if err := p.restoreMachineAuthored(ctx, o, issued, *before); err != nil {
				return err
			}
			continue
		}
		index := -1
		for n := range o.Entries {
			if o.Entries[n].Path == issued.Path {
				index = n
			}
		}
		input, present := wanted[issued.Path]
		if present && input.proof == issued && (s.zcode != nil || retiredSkillBacking(o.Proposal.MachineRestore.RetiredSkillLinks, issued.Path)) {
			continue
		}
		if present && retiredSkillBacking(o.Proposal.MachineRestore.RetiredSkillLinks, issued.Path) {
			if err := p.restoreMachineAuthored(ctx, o, issued, input.proof); err != nil {
				return err
			}
			continue
		}
		if index < 0 {
			e := entry{Path: issued.Path}
			if present {
				prior := issued
				e.Previous = &prior
			} else {
				current := issued
				e.Current = &current
			}
			o.Entries = append(o.Entries, e)
			index = len(o.Entries) - 1
			if err := s.saveOperation(ctx, o); err != nil {
				return err
			}
		}
		e := &o.Entries[index]
		if present {
			if e.Current != nil {
				if err := s.target.CheckPublication(ctx, *e.Current); err != nil {
					if s.options.machineMembership == nil || e.Previous == nil || s.target.CheckPublication(ctx, *e.Previous) != nil || s.target.CheckPublicationFile(ctx, *e.Current, e.Current.Anchor) != nil {
						return err
					}
					// The earlier authorizer rejected after persisting this exact
					// anchored proposal. This explicit, fenced retry publishes it
					// only over the exact still-public issued After.
					if err := s.target.RestorePreviousPublication(ctx, *e.Current, e.Previous); err != nil {
						return err
					}
				}
				continue
			}
			raw, version, err := s.target.SelectPublicationInput(ctx, issued, issued.Path, s.resourceLimit(issued.Path))
			if err != nil {
				return err
			}
			if digest(raw) != issued.SHA {
				_ = version.Close()
				return ErrRecovery
			}
			err = s.target.ReplaceInput(ctx, issued.Path, issued.SHA, fs.FileMode(issued.Mode), version, input.raw, fs.FileMode(input.proof.Mode), s.resourceLimit(issued.Path), func(proof safeio.PublicationProof) error {
				e.Current = &proof
				o.Proposal.Resources = append(o.Proposal.Resources, proof)
				slices.SortFunc(o.Proposal.Resources, func(a, b safeio.PublicationProof) int {
					if a.Path < b.Path {
						return -1
					}
					if a.Path > b.Path {
						return 1
					}
					return 0
				})
				return s.recordMachinePublication(ctx, o, proof, "machine-restore-proof-recorded:")
			})
			closeErr := version.Close()
			if err != nil || closeErr != nil {
				return errors.Join(err, closeErr)
			}
		} else {
			if e.Removal != nil {
				if err := s.target.RecoverRemovalProof(ctx, *e.Removal); err != nil {
					return err
				}
				if _, err := s.target.EntryKind(issued.Path); errors.Is(err, fs.ErrNotExist) {
					// This operation's recorded public absence is still exact.
				} else {
					if err := s.target.CheckPublication(ctx, issued); err != nil {
						return err
					}
					// Recovery confirmed the earlier private preparation had
					// not captured our public version. Reissue a typed removal.
					e.Removal = nil
					if err := s.saveOperation(ctx, o); err != nil {
						return err
					}
				}
			}
			if e.Removal == nil {
				if err := s.target.CheckPublication(ctx, issued); err != nil {
					return err
				}
				if err := s.target.RemovePublishedWithProof(ctx, issued, s.resourceLimit(issued.Path), func(proof safeio.RemovalProof) error {
					e.Removal = &proof
					if err := s.saveOperation(ctx, o); err != nil {
						return err
					}
					return checkpoint(ctx, s.options, "machine-compensation-removal-prepared:"+issued.Path)
				}); err != nil {
					return err
				}
			}
		}
		if err := checkpoint(ctx, s.options, "machine-compensation-after-file:"+issued.Path); err != nil {
			return err
		}
	}
	if changes := o.Proposal.MachineRestore.LinkToCopy; len(changes) != 0 {
		adoption, err := s.restoreLifecycleAdoption(ctx, o.Proposal.MachineRestore, p.after)
		if err != nil {
			return err
		}
		if err := s.verifyLifecycleChangesBefore(ctx, &operation{PreviousReceipt: o.Proposal.MachineRestore.Before, ModeChanges: changes}, adoption); err != nil {
			return err
		}
		if err := s.restoreLifecycleConversions(ctx, &operation{ModeChanges: changes}); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "machine-compensation-after-mode-restoration"); err != nil {
			return err
		}
	}
	if changes := o.Proposal.MachineRestore.RetiredSkillLinks; len(changes) != 0 {
		if err := s.verifyLifecycleChangesBefore(ctx, &operation{PreviousReceipt: o.Proposal.MachineRestore.Before, ModeChanges: changes}, nil); err != nil {
			return err
		}
		if err := s.restoreLifecycleConversions(ctx, &operation{ModeChanges: changes}); err != nil {
			return err
		}
	}
	if retired := o.Proposal.MachineRestore.RetiredRuntime; retired != nil {
		if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
			return err
		}
		if s.target.CheckPublication(ctx, *retired) != nil {
			present, err := s.peerRuntimeConfigured(ctx)
			if err != nil || present {
				return errors.Join(ErrRecovery, err)
			}
			if err := s.target.RestorePreviousPublication(ctx, *retired, nil); err != nil {
				return err
			}
		}
	}
	for _, skill := range o.Proposal.MachineRestore.RetiredSkills {
		if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
			return err
		}
		if s.target.CheckPublication(ctx, skill) != nil {
			if err := s.target.RestorePreviousPublication(ctx, skill, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *MachineParticipant) restoreMachineAuthored(ctx context.Context, o *operation, issued, before safeio.PublicationProof) error {
	s := p.active
	if !slices.ContainsFunc(o.Entries, func(e entry) bool { return e.Path == issued.Path }) {
		o.Entries = append(o.Entries, entry{Path: issued.Path, Previous: &issued, Current: &before})
		if slices.ContainsFunc(p.current.Resources, func(proof safeio.PublicationProof) bool { return proof.Path == issued.Path }) {
			o.Proposal.Resources = append(o.Proposal.Resources, before)
			slices.SortFunc(o.Proposal.Resources, func(a, b safeio.PublicationProof) int { return strings.Compare(a.Path, b.Path) })
		}
		if err := s.saveOperation(ctx, o); err != nil {
			return err
		}
	}
	if s.target.CheckPublication(ctx, before) == nil {
		return nil
	}
	if err := s.target.RestorePreviousPublication(ctx, before, &issued); err != nil {
		return err
	}
	return checkpoint(ctx, s.options, "machine-compensation-after-file:"+issued.Path)
}

// Compensate publishes a new revision restoring the captured Before only
// while the exact issued After still belongs to this operation. It preserves
// committed history and never rewinds current.json or the revision floor.
func (p *MachineParticipant) Compensate(ctx context.Context) (out MachineOutcome, returned error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out = p.outcome
	defer func() {
		if p.compensation != nil {
			out.CompensationTransactionID = p.compensation.ID
		}
		if returned != nil && (out.Result.OperationCommitted || p.compensation != nil) {
			out.Result.RecoveryRequired = true
		}
		p.outcome = out
	}()
	if p.closed {
		return out, fs.ErrClosed
	}
	if !p.applied || !out.Changed || !out.Result.OperationCommitted {
		return out, nil
	}
	if out.Compensated {
		if p.options.machineMembership != nil && (out.Result.RecoveryRequired || !out.CompensationDurable) {
			return p.recoverCommittedCompensation(ctx, out)
		}
		return out, p.checkAfter(ctx)
	}
	if p.compensation == nil {
		if err := p.checkAfter(ctx); err != nil {
			return out, err
		}
		if _, err := p.beginCompensation(ctx); err != nil {
			return out, err
		}
	}
	o := p.compensation
	s := p.active
	out.CompensationTransactionID = o.ID
	if p.compensationReceipt {
		if p.options.machineMembership != nil {
			view, err := s.selectRecovery(ctx, o)
			if err != nil {
				return out, err
			}
			committed := view.terminalPresent && view.terminal.Status == "committed" && !view.pending
			view.close()
			if committed {
				return p.recoverCommittedCompensation(ctx, out)
			}
		}
		if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
			return out, err
		}
		final, err := s.finishReceipt(ctx, o)
		if final.Committed {
			return p.finishCompensation(ctx, out, final, err)
		}
		if err != nil {
			return out, err
		}
		if p.options.machineMembership != nil && (p.afterWire == nil || p.afterWire.version == nil) {
			w, err := readWire(ctx, s.home, s.currentPath)
			if err != nil {
				return out, err
			}
			if !w.present || string(w.raw) != string(o.PreviousReceipt) {
				w.close()
				return out, ErrRecovery
			}
			if err := closeTransferWire(p.afterWire); err != nil {
				w.close()
				return out, err
			}
			p.afterWire, p.compensationReceipt = w, false
		}
	}
	if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
		return out, err
	}
	if err := p.afterWire.version.Check(ctx, s.home, s.currentPath); err != nil {
		return out, err
	}
	if err := s.machineRestoreOperationIntent(o, intentForMachineRestore(o, p.inputs)); err != nil {
		return out, err
	}
	if err := p.compensateFiles(ctx, o); err != nil {
		return out, err
	}
	if err := s.postflightMachineRestore(ctx, o); err != nil {
		return out, err
	}
	if err := checkpoint(ctx, s.options, "machine-compensation-before-receipt"); err != nil {
		return out, err
	}
	if err := s.checkMachineRestoreProgress(ctx, o); err != nil {
		return out, err
	}
	p.compensationReceipt = true
	publication, err := s.home.PublishFixedRetained(ctx, s.currentPath, o.IntentSHA256, digest(o.PreviousReceipt), true, encode(o.Proposal))
	o.ReceiptPublication = publication
	out.CompensationCommitted = out.CompensationCommitted || publication.Committed
	out.CompensationDurable = out.CompensationDurable || publication.Committed && publication.Durable
	out.FreshDurabilityConfirmed = out.FreshDurabilityConfirmed || publication.Committed && publication.Durable
	if err != nil && !publication.Committed {
		return out, err
	}
	if checkpointErr := checkpoint(ctx, s.options, "machine-compensation-after-receipt"); checkpointErr != nil {
		return out, errors.Join(err, checkpointErr)
	}
	final, finishErr := s.finishReceipt(ctx, o)
	if !final.Committed {
		return out, errors.Join(ErrRecovery, err, finishErr)
	}
	return p.finishCompensation(ctx, out, final, errors.Join(err, finishErr))
}

func (p *MachineParticipant) finishCompensation(ctx context.Context, out MachineOutcome, final safeio.FixedOutcome, priorErr error) (MachineOutcome, error) {
	out.CompensationCommitted = out.CompensationCommitted || final.Committed
	out.CompensationDurable = out.CompensationDurable || final.Committed && final.Durable
	// A known fixed-current commit is retained even if a new foreign input
	// blocks the terminal callback. It is not a completed compensation yet.
	if priorErr != nil {
		view, err := p.active.selectRecovery(ctx, p.compensation)
		terminal := err == nil && view.terminalPresent && view.terminal.Status == "committed" && !view.pending
		if view != nil {
			view.close()
		}
		if !terminal {
			return out, errors.Join(priorErr, err, ErrRecovery)
		}
	}
	out.Compensated = true
	out.FreshDurabilityConfirmed = out.FreshDurabilityConfirmed || final.Durable
	out.Result.RecoveryRequired = priorErr != nil || !out.CompensationDurable
	closeErr := closeTransferWire(p.afterWire)
	p.afterWire = nil
	p.after = p.compensation.Proposal
	var readErr error
	p.afterWire, readErr = readWire(ctx, p.active.home, p.active.currentPath)
	return out, errors.Join(priorErr, closeErr, readErr)
}

func intentForMachineRestore(o *operation, inputs []machineInput) intent {
	resources := []resource{}
	for _, input := range inputs {
		resources = append(resources, resource{Path: input.proof.Path, SHA256: input.proof.SHA, Mode: input.proof.Mode})
	}
	if len(o.Proposal.MachineRestore.authoredDocuments()) != 0 {
		var prior receipt
		if json.Unmarshal(o.Proposal.MachineRestore.Before, &prior) == nil {
			for n, proof := range prior.Resources {
				if before := o.Proposal.MachineRestore.authoredBefore(proof.Path); before != nil {
					resources = slices.Insert(resources, n, resource{Path: before.Path, SHA256: before.SHA, Mode: before.Mode})
				}
			}
		}
	}
	return intent{Format: operationFormat, Binding: o.Binding, ID: o.ID, Revision: o.Revision, Source: o.Source, PreviousReceiptSHA256: digest(o.PreviousReceipt), Resources: resources, Runtime: o.Proposal.Runtime, Lifecycle: o.Proposal.Lifecycle, MachineRestore: o.Proposal.MachineRestore}
}

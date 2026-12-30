package installunit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selected) prepareDirectories(ctx context.Context, previous *operation, owned bool) ([]directory, error) {
	if err := s.checkSourceUniverse(ctx); err != nil {
		return nil, err
	}
	known := map[string]directory{}
	if previous != nil {
		for _, d := range previous.Directories {
			known[d.Path] = d
		}
	}
	dirs := []directory{}
	for _, legacy := range s.legacyRuntimePaths() {
		if _, err := s.target.EntryKind(legacy); !errors.Is(err, fs.ErrNotExist) {
			return nil, ErrConflict
		}
	}
	if !owned {
		for _, r := range s.resources {
			if s.dshPatch(r.Path) && s.dsh.version != nil {
				continue
			}
			if s.codexProjectDocument(r.Path) && s.codexProject.document != nil && s.codexProject.document.version != nil {
				continue
			}
			if s.cursorHooks(r.Path) && s.cursor != nil && s.cursor.version != nil {
				continue
			}
			if s.claudeDocument(r.Path) && s.claude != nil {
				shared := false
				for _, d := range s.claude.documents {
					if d.name == r.Path && d.version != nil {
						shared = true
					}
				}
				if shared {
					continue
				}
			}
			if s.codexDocument(r.Path) && s.codex != nil && s.codex.document != nil && s.codex.document.version != nil {
				continue
			}
			if s.zcodeDocument(r.Path) && s.zcode != nil {
				shared := false
				for _, d := range s.zcode.documents {
					shared = shared || d.name == r.Path && d.version != nil
				}
				if shared {
					continue
				}
			}
			if _, err := s.target.EntryKind(r.Path); !errors.Is(err, fs.ErrNotExist) {
				return nil, ErrConflict
			}
		}
	}
	for _, relative := range s.resourceDirectories() {
		if s.modeChangeSkipsDirectory(relative) {
			continue
		}
		mode, err := s.target.EntryKind(relative)
		if err == nil {
			if !mode.IsDir() {
				return nil, ErrConflict
			}
			// Native packages also contain sources/<hash>/skills/<name>.
			// Only a lifecycle mode request creates a fresh link backing;
			// authenticated native package files need not become empty on update.
			if s.exclusiveSkillDirectory(relative) && (!owned || s.lifecycle != nil && s.lifecycleBackingDirectory(relative) && !s.currentLifecycleBackingDirectory(relative)) {
				d, ok := known[relative]
				if !ok {
					return nil, ErrConflict
				}
				opened, e := s.target.OpenDirectory(relative)
				if e != nil {
					return nil, e
				}
				id, e := safeio.DirectoryIdentity(opened)
				_ = opened.Close()
				if e != nil || id != d.NativeID {
					return nil, ErrRecovery
				}
				entries, e := s.target.ReadDirBounded(ctx, relative, 64)
				if e != nil || len(entries) != 0 {
					return nil, ErrRecovery
				}
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		} else if err := s.target.EnsureDirectory(ctx, relative); err != nil {
			return nil, err
		}
		opened, err := s.target.OpenDirectory(relative)
		if err != nil {
			return nil, err
		}
		id, err := safeio.DirectoryIdentity(opened)
		_ = opened.Close()
		if err != nil {
			return nil, err
		}
		parentID := s.binding.TargetID
		if path.Dir(relative) == "." {
			// Common-parent native layouts may name an exact resource outside
			// the selected storage directory. Its immediate parent can be the
			// retained store root, which is not a child OpenDirectory path.
			parentID = s.binding.StoreID
		} else if path.Dir(relative) != s.binding.Target {
			parent, err := s.target.OpenDirectory(path.Dir(relative))
			if err != nil {
				return nil, err
			}
			parentID, err = safeio.DirectoryIdentity(parent)
			_ = parent.Close()
			if err != nil {
				return nil, err
			}
		}
		if err := s.recordCodexProjectParent(ctx, relative, id); err != nil {
			return nil, err
		}
		dirs = append(dirs, directory{Path: relative, NativeID: id, ParentID: parentID, CreationUnproven: true})
	}
	return dirs, nil
}

func (s *selected) checkDirectories(ctx context.Context, o *operation, allowResources bool) error {
	var restoreResources []safeio.PublicationProof
	restoreRead := false
	for _, legacy := range s.legacyRuntimePaths() {
		if _, err := s.target.EntryKind(legacy); !errors.Is(err, fs.ErrNotExist) {
			return ErrRecovery
		}
	}
	for _, d := range o.Directories {
		checkedPath := s.modeDirectoryPath(ctx, o, d.Path)
		if o.Proposal.MachineRestore != nil {
			var err error
			checkedPath, err = s.machineCopyNamespace(ctx, o.Proposal.MachineRestore, checkedPath)
			if err != nil {
				return err
			}
		}
		opened, err := s.target.OpenDirectory(checkedPath)
		if err != nil {
			return err
		}
		id, err := safeio.DirectoryIdentity(opened)
		_ = opened.Close()
		if err != nil || id != d.NativeID {
			return ErrRecovery
		}
		parentID := s.binding.TargetID
		if path.Dir(d.Path) == "." {
			parentID = s.binding.StoreID
		} else if path.Dir(d.Path) != s.binding.Target {
			parent, err := s.target.OpenDirectory(path.Dir(d.Path))
			if err != nil {
				return err
			}
			parentID, err = safeio.DirectoryIdentity(parent)
			_ = parent.Close()
			if err != nil {
				return err
			}
		}
		if d.ParentID != parentID {
			return ErrRecovery
		}
		// Shared SDK folders are containers, never an owned inventory. Exact
		// selected/legacy paths are checked separately; do not enumerate peers
		// or apply the private skill-directory member limit to unrelated files.
		if !s.exclusiveSkillDirectory(d.Path) {
			continue
		}
		entries, err := s.target.ReadDirBounded(ctx, checkedPath, 64)
		if err != nil {
			return err
		}
		allowed := map[string]bool{}
		for _, child := range o.Directories {
			if path.Dir(child.Path) == d.Path {
				allowed[path.Base(child.Path)] = true
			}
		}
		allowedProofs := o.Proposal.Resources
		if o.Proposal.MachineRestore != nil {
			if !restoreRead {
				issued, _, err := s.machineRestorePair(o.Proposal.MachineRestore)
				if err != nil {
					return err
				}
				restoreResources = append(slices.Clone(allowedProofs), issued.Resources...)
				restoreRead = true
			}
			allowedProofs = restoreResources
		}
		for _, proof := range allowedProofs {
			if path.Dir(proof.Path) == d.Path {
				allowed[path.Base(proof.Path)] = allowResources
				allowed[path.Base(proof.Anchor)] = true
			}
		}
		for _, e := range o.Entries {
			for _, p := range []*safeio.PublicationProof{e.Current, e.Previous} {
				if p != nil && path.Dir(p.Path) == d.Path {
					allowed[path.Base(p.Path)] = allowResources
					allowed[path.Base(p.Anchor)] = true
					allowed[path.Base(p.Temporary)] = true
				}
			}
		}
		if o.Proposal.MachineRestore != nil {
			if err := s.allowMachineRestoreRemovals(ctx, o, d.Path, checkedPath, allowed); err != nil {
				return err
			}
		}
		for _, entry := range entries {
			if !allowed[entry.Name()] {
				return ErrRecovery
			}
		}
	}
	return s.checkRoots(ctx, false)
}

func (s *selected) begin(ctx context.Context, previous *operation, current receipt, currentRaw []byte) (*operation, error) {
	if s.options.machineMembership != nil {
		if err := s.options.machineMembership.check(ctx); err != nil {
			return nil, err
		}
		if err := s.options.machineMembership.ensureLocator(ctx, s.options, s.binding, s.sourceIdentity()); err != nil {
			return nil, fmt.Errorf("bind unit to the machine operation: %w", err)
		}
	}
	maintenanceCurrent := current
	if s.codexAdoption != nil {
		maintenanceCurrent = receipt{}
		if len(currentRaw) != 0 {
			var err error
			maintenanceCurrent, err = s.decodeReceipt(currentRaw)
			if err != nil {
				return nil, err
			}
		}
	}
	if err := s.maintainTransactions(ctx, previous, maintenanceCurrent, currentRaw); err != nil {
		return nil, &transactionRetentionError{err}
	}
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir+"/transactions", maxTransactions)
	if err != nil {
		return nil, err
	}
	if len(entries) >= maxTransactions {
		return nil, errors.New("installation unit journal capacity reached; retained transactions require maintenance")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	dsh, err := s.anchorDSH(ctx)
	if err != nil {
		return nil, err
	}
	cursor, err := s.anchorCursor(ctx)
	if err != nil {
		return nil, err
	}
	claude, err := s.anchorClaude(ctx)
	if err != nil {
		return nil, err
	}
	codexProject, err := s.anchorCodexProject(ctx)
	if err != nil {
		return nil, fmt.Errorf("seal Codex project Hook inputs: %w", err)
	}
	codex, err := s.anchorCodex(ctx)
	if err != nil {
		return nil, err
	}
	zcode, err := s.anchorZcode(ctx)
	if err != nil {
		return nil, err
	}
	dirs, err := s.prepareDirectories(ctx, previous, len(currentRaw) > 0 || s.codexAdoption != nil)
	if err != nil {
		return nil, fmt.Errorf("prepare unit resource directories: %w", err)
	}
	o := &operation{Format: operationFormat, Binding: s.binding, ID: id, Revision: current.Revision + 1, Status: "applying", Source: s.sourceIdentity(), PreviousReceipt: currentRaw, Directories: dirs, Entries: []entry{}, Proposal: receipt{Format: receiptFormat, Binding: s.binding, Revision: current.Revision + 1, TransactionID: id, Source: s.sourceIdentity(), Resources: append([]safeio.PublicationProof{}, current.Resources...)}}
	if s.codexAdoption != nil && len(currentRaw) == 0 {
		wanted := map[string]bool{}
		for _, r := range s.resources {
			wanted[r.Path] = true
		}
		kept := []safeio.PublicationProof{}
		for _, p := range o.Proposal.Resources {
			if wanted[p.Path] {
				kept = append(kept, p)
			}
		}
		o.Proposal.Resources = kept
		o.Revision = 1
		o.Proposal.Revision = 1
	}
	o.Proposal.Runtime = s.runtimeRecord()
	if cursor != nil && cursor.RetiredDocument != nil {
		kept := o.Proposal.Resources[:0]
		for _, proof := range o.Proposal.Resources {
			if proof.Path != cursor.RetiredDocument.Path {
				kept = append(kept, proof)
			}
		}
		o.Proposal.Resources = kept
	}
	o.Proposal.Lifecycle = s.lifecycle
	if codexProject != nil {
		spec := codexProject.Spec
		o.Proposal.CodexProject = &spec
		o.Proposal.CodexProjects = projectOtherSpecs(codexProject)
		for _, proof := range s.codexProjectProofsForOthers(codexProject) {
			replaced := false
			for n, p := range o.Proposal.Resources {
				if p.Path == proof.Path {
					o.Proposal.Resources[n] = proof
					replaced = true
				}
			}
			if !replaced {
				o.Proposal.Resources = append(o.Proposal.Resources, proof)
			}
		}
	}
	o.ModeChanges = s.sealLifecycleChanges(id)
	if dsh != nil {
		spec := dsh.Spec
		o.Proposal.DSH = &spec
	}
	if claude != nil {
		spec := claude.Spec
		o.Proposal.Claude = &spec
	}
	if codex != nil {
		spec := codex.Spec
		o.Proposal.Codex = &spec
	}
	if zcode != nil {
		spec := zcode.Spec
		o.Proposal.ZCode = &spec
		if current.ZCode != nil && (current.ZCode.CacheRoot != spec.CacheRoot || zcode.MissingCache) {
			// Keep the former package only in the authenticated Before. The
			// staged proposal owns the new package and shared documents.
			o.Proposal.Resources = s.zcodeSharedProofs(o.Proposal.Resources)
		}
	}
	i := intent{MachineMembership: machineMembershipFacts(s.options), Format: operationFormat, Binding: s.binding, ID: id, Revision: o.Revision, Source: o.Source, PreviousReceiptSHA256: optionalDigest(currentRaw), Resources: s.resources, Runtime: s.runtimeRecord(), Lifecycle: s.lifecycle, ModeChanges: o.ModeChanges, DSH: dsh, Cursor: cursor, Claude: claude, Codex: codex, CodexProject: codexProject, ZCode: zcode}
	if s.codexAdoption != nil {
		i.CodexAdoption = s.codexAdoption.spec
	}
	raw := encode(i)
	if len(raw) > maxMetadataBytes {
		return nil, ErrConflict
	}
	if err := s.checkCodexNativeJournalEnvelope(o, i, current); err != nil {
		return nil, err
	}
	o.IntentSHA256 = digest(raw)
	if !validSource(o.Source) {
		return nil, ErrConflict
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
	if previous != nil {
		o.wire = previous.wire
		previous.wire = nil
	}
	if err := s.saveOperation(ctx, o); err != nil {
		return o, err
	}
	return o, checkpoint(ctx, s.options, "prepared")
}

func (s *selected) apply(ctx context.Context, o *operation, current receipt) (safeio.FixedOutcome, error) {
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if runtimeAdapter(s.options.Tool) && !s.materialized {
		return safeio.FixedOutcome{}, ErrConflict
	}
	if err := s.checkSourceUniverse(ctx); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.startLifecycleConversions(ctx, o, current); err != nil {
		return safeio.FixedOutcome{}, err
	}
	owned := map[string]safeio.PublicationProof{}
	for _, proof := range current.Resources {
		if s.zcode != nil && s.zcode.missingCache && !s.zcodeDocument(proof.Path) {
			continue
		}
		owned[proof.Path] = proof
	}
	if s.codexProject != nil && s.codexProject.document != nil {
		d := s.codexProject.document
		if d.before != nil {
			owned[d.name] = *d.before
		} else {
			delete(owned, d.name)
		}
	}
	if s.cursor != nil && s.cursor.before != nil {
		owned[s.cursor.before.Path] = *s.cursor.before
	}
	if s.claude != nil && s.claude.mode == "native" {
		for _, d := range s.claude.documents {
			if d.before != nil {
				owned[d.name] = *d.before
			} else {
				delete(owned, d.name)
			}
		}
	}
	if s.codex != nil && s.codex.mode == "native" && s.codex.document != nil {
		d := s.codex.document
		if d.before != nil {
			owned[d.name] = *d.before
		} else {
			delete(owned, d.name)
		}
	}
	if s.zcode != nil {
		for _, d := range s.zcode.documents {
			if d.before != nil {
				owned[d.name] = *d.before
			} else {
				delete(owned, d.name)
			}
		}
	}
	if s.dsh != nil && s.dsh.before != nil {
		owned[s.dsh.before.Path] = *s.dsh.before
	}
	publications := s.publicationResources()
	if retired := s.cursorRetirementResource(); retired != nil {
		publications = append(append([]resource(nil), publications...), *retired)
	}
	for _, resource := range publications {
		// Shared host documents bind the actual current Before, which may
		// include user edits since the older receipt. Even identical desired
		// bytes need a fresh publication proof in this transaction's proposal.
		if prior, ok := owned[resource.Path]; ok && prior.SHA == resource.SHA256 && prior.Mode == resource.Mode && !s.sharedDocument(resource.Path) {
			continue
		}
		if err := forwardCheckpoint(ctx, s.options, "before-file:"+resource.Path); err != nil {
			return safeio.FixedOutcome{}, err
		}
		if err := s.checkRuntimeOwner(ctx); err != nil {
			return safeio.FixedOutcome{}, err
		}
		if err := s.checkRoots(ctx, false); err != nil {
			return safeio.FixedOutcome{}, err
		}
		e := entry{Path: resource.Path}
		var priorInput *safeio.InputVersion
		if prior, ok := owned[resource.Path]; ok {
			if err := s.target.CheckPublication(ctx, prior); err != nil {
				return safeio.FixedOutcome{}, err
			}
			var oldRaw []byte
			var version *safeio.InputVersion
			var err error
			if runtime.GOOS == "windows" {
				oldRaw, version, err = s.selectWindowsPrivateProofInput(ctx, prior, resource.Path)
			} else {
				oldRaw, version, err = s.target.SelectInput(ctx, resource.Path, s.resourceLimit(resource.Path), safeio.InputAuthored)
			}
			if err != nil {
				return safeio.FixedOutcome{}, err
			}
			if digest(oldRaw) != prior.SHA || s.target.CheckPublication(ctx, prior) != nil {
				_ = version.Close()
				return safeio.FixedOutcome{}, ErrConflict
			}
			priorInput = version
			e.Previous = &prior
		} else if _, err := s.target.EntryKind(resource.Path); !errors.Is(err, fs.ErrNotExist) {
			return safeio.FixedOutcome{}, ErrConflict
		}
		o.Entries = append(o.Entries, e)
		if err := s.saveOperation(ctx, o); err != nil {
			if priorInput != nil {
				_ = priorInput.Close()
			}
			return safeio.FixedOutcome{}, err
		}
		index := len(o.Entries) - 1
		authorize := func(proof safeio.PublicationProof) error {
			if err := s.checkRoots(ctx, false); err != nil {
				return err
			}
			if s.codexDocument(proof.Path) {
				if err := s.checkCodexOfficialSnapshots(ctx); err != nil {
					return err
				}
			}
			o.Entries[index].Current = &proof
			if s.cursorRetiringPath(proof.Path) {
				o.Proposal.CursorRetirement = &proof
				return s.recordMachinePublication(ctx, o, proof, "machine-unit-proof-recorded:")
			}
			replaced := false
			for n, p := range o.Proposal.Resources {
				if p.Path == proof.Path {
					o.Proposal.Resources[n] = proof
					replaced = true
				}
			}
			if !replaced {
				o.Proposal.Resources = append(o.Proposal.Resources, proof)
			}
			return s.recordMachinePublication(ctx, o, proof, "machine-unit-proof-recorded:")
		}
		var err error
		if e.Previous == nil {
			if s.lifecycle != nil {
				parentID := ""
				parentName := path.Dir(resource.Path)
				if parentName == s.binding.Target {
					parentID = s.binding.TargetID
				} else if parentName == "." {
					parentID = s.binding.StoreID
				} else {
					for _, d := range o.Directories {
						if d.Path == parentName {
							parentID = d.NativeID
						}
					}
				}
				if parentID == "" {
					return safeio.FixedOutcome{}, ErrConflict
				}
				err = s.target.PublishModeInDirectory(ctx, resource.Path, parentID, resource.Content, fs.FileMode(resource.Mode), authorize)
			} else {
				err = s.target.PublishModeContext(ctx, resource.Path, resource.Content, fs.FileMode(resource.Mode), authorize)
			}
		} else {
			err = s.target.ReplaceInput(ctx, resource.Path, e.Previous.SHA, fs.FileMode(e.Previous.Mode), priorInput, resource.Content, fs.FileMode(resource.Mode), s.resourceLimit(resource.Path), authorize)
		}
		if priorInput != nil {
			_ = priorInput.Close()
		}
		if err != nil {
			return safeio.FixedOutcome{}, err
		}
		if runtime.GOOS == "windows" && (s.cursorHooks(resource.Path) || s.dshPatch(resource.Path) || s.windowsCodexSharedPath(resource.Path) || s.zcodeDocument(resource.Path) || s.claudeDocument(resource.Path)) {
			if o.Entries[index].Current == nil {
				return safeio.FixedOutcome{}, ErrConflict
			}
			err = s.target.ConfirmPublicationDurable(ctx, *o.Entries[index].Current, s.resourceLimit(resource.Path))
		} else {
			err = s.target.ConfirmFileDurable(ctx, resource.Path, resource.SHA256, s.resourceLimit(resource.Path))
		}
		if err != nil {
			return safeio.FixedOutcome{}, err
		}
		if err := forwardCheckpoint(ctx, s.options, "after-file:"+resource.Path); err != nil {
			return safeio.FixedOutcome{}, err
		}
	}
	if err := s.captureLifecycleCopyDirectories(ctx, o, current); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.applyLifecycleLinks(ctx, o, current); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.retireRuntimeRole(ctx, o, current); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.retireClaudeFallback(ctx, o, current); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.retireCodexFallback(ctx, o, current); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if nativeGlobal(s.options.Tool, s.options.Scope) || o.Proposal.Lifecycle != nil {
		desired := map[string]bool{}
		for _, r := range s.resources {
			desired[r.Path] = true
		}
		kept := []safeio.PublicationProof{}
		for _, p := range o.Proposal.Resources {
			if desired[p.Path] {
				kept = append(kept, p)
			}
		}
		o.Proposal.Resources = kept
	}
	slices.SortFunc(o.Proposal.Resources, func(a, b safeio.PublicationProof) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	if err := s.checkRuntimeOwner(ctx); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.postflight(ctx, o); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.acceptCodexRequestedCapability(); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := forwardCheckpoint(ctx, s.options, "postflight"); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.saveOperation(ctx, o); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := forwardCheckpoint(ctx, s.options, "before-receipt"); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.checkRuntimeOwner(ctx); err != nil {
		return safeio.FixedOutcome{}, err
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return safeio.FixedOutcome{}, err
	}
	proposal := encode(o.Proposal)
	out, err := s.home.PublishFixedRetained(ctx, s.currentPath, o.IntentSHA256, optionalDigest(o.PreviousReceipt), len(o.PreviousReceipt) > 0, proposal)
	o.ReceiptPublication = out
	if err != nil && !out.Committed {
		return out, err
	}
	if e := checkpoint(ctx, s.options, "after-receipt"); e != nil {
		return out, errors.Join(err, e)
	}
	if e := s.saveOperation(ctx, o); e != nil {
		return out, errors.Join(err, e)
	}
	final, finalErr := s.finishReceipt(ctx, o)
	if final.Committed || final.Published || final.RecoveryRequired {
		out = final
	}
	return out, errors.Join(err, finalErr)
}

func (s *selected) postflight(ctx context.Context, o *operation) error {
	if o.Proposal.MachineRestore != nil {
		return s.postflightMachineRestore(ctx, o)
	}
	if o.Proposal.CodexProject == nil && s.options.codexProjectLayout != nil && s.options.codexProjectLayout.Legacy != nil {
		return s.options.codexProjectLayout.Legacy.old.postflight(ctx, o)
	}
	if len(o.ModeChanges) != 0 {
		raw, err := s.home.ReadFile(s.intentPath(o.ID), maxMetadataBytes)
		i, decodeErr := s.decodeIntent(raw, o.ID)
		if err != nil || decodeErr != nil || digest(raw) != o.IntentSHA256 {
			return errors.Join(ErrConflict, err, decodeErr)
		}
		if err := s.verifyLifecycleChangesBefore(ctx, o, i.CodexAdoption); err != nil {
			return err
		}
	}
	if err := s.verifyLifecycleLinks(ctx, o.Proposal); err != nil {
		return err
	}
	r, err := s.decodeReceipt(encode(o.Proposal))
	if err != nil {
		return err
	}
	if err := s.verifyReceiptResources(ctx, r, true); err != nil {
		return err
	}
	expected := s.resources
	if runtimeAdapter(s.options.Tool) || o.Proposal.CodexProject != nil || o.Proposal.Claude != nil || o.Proposal.Codex != nil || o.Proposal.ZCode != nil || o.Proposal.DSH != nil {
		// A retained-current finalizer is finishing its sealed transaction,
		// whose merged user document may differ from today's pure renderer.
		// Exact output bytes/modes still come from that authenticated intent.
		w, err := readWire(ctx, s.home, s.intentPath(o.ID))
		if err != nil {
			return err
		}
		defer w.close()
		i, err := s.decodeIntent(w.raw, o.ID)
		if err != nil || digest(w.raw) != o.IntentSHA256 || s.operationIntent(o, i) != nil {
			return ErrConflict
		}
		if err := s.postflightCursorRetirement(ctx, o, i); err != nil {
			return err
		}
		expected = i.Resources
	}
	for _, resource := range expected {
		found := false
		for _, proof := range r.Resources {
			if proof.Path == resource.Path && proof.SHA == resource.SHA256 && proof.Mode == resource.Mode {
				found = true
			}
		}
		if !found {
			return ErrConflict
		}
	}
	if err := s.checkDirectories(ctx, o, true); err != nil {
		return err
	}
	if o.Proposal.CodexProject != nil {
		if err := s.postflightCodexProject(ctx, o.Proposal); err != nil {
			return err
		}
		if o.Proposal.Codex == nil {
			return nil
		}
	}
	if o.Proposal.DSH != nil {
		return s.postflightDSH(ctx, o.Proposal, dshOperationPublications(o))
	}
	if o.Proposal.Claude != nil {
		extras := []safeio.PublicationProof{}
		for _, e := range o.Entries {
			for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
				if p != nil {
					extras = append(extras, *p)
				}
			}
		}
		return s.postflightClaude(ctx, o.Proposal, extras)
	}
	if o.Proposal.Codex != nil {
		extras := []safeio.PublicationProof{}
		for _, e := range o.Entries {
			for _, p := range []*safeio.PublicationProof{e.Previous, e.Current} {
				if p != nil {
					extras = append(extras, *p)
				}
			}
		}
		return s.postflightCodex(ctx, o.Proposal, extras)
	}
	if o.Proposal.ZCode != nil {
		extras := []safeio.PublicationProof{}
		for _, entry := range o.Entries {
			for _, proof := range []*safeio.PublicationProof{entry.Previous, entry.Current} {
				if proof != nil {
					extras = append(extras, *proof)
				}
			}
		}
		return s.postflightZcode(ctx, o.Proposal, extras)
	}
	return nil
}

func (s *selected) finishReceipt(ctx context.Context, o *operation) (safeio.FixedOutcome, error) {
	view, err := s.selectRecovery(ctx, o)
	if err != nil {
		return safeio.FixedOutcome{}, err
	}
	defer view.close()
	if view.terminalPresent && !view.pending {
		if view.terminal.Status == "committed" {
			return safeio.FixedOutcome{Committed: true, Published: true, Durable: true, Target: s.currentPath}, nil
		}
		return safeio.FixedOutcome{Target: s.currentPath}, nil
	}
	if err := view.check(ctx, s); err != nil {
		return safeio.FixedOutcome{}, err
	}
	out, err := s.home.FinalizeFixedRetained(ctx, s.currentPath, o.IntentSHA256, func(decision safeio.FixedDecision) error {
		if decision.IntentSHA != o.IntentSHA256 || decision.ProposalSHA != digest(encode(o.Proposal)) || decision.PriorSHA != optionalDigest(o.PreviousReceipt) {
			return ErrConflict
		}
		if decision.Status == "committed" {
			if err := s.checkRoots(ctx, true); err != nil {
				return err
			}
			if err := s.postflight(ctx, o); err != nil {
				return err
			}
			return s.publishTerminal(ctx, o, "committed", digest(encode(o.Proposal)))
		}
		return s.publishTerminal(ctx, o, "aborted", "")
	})
	if out.Committed {
		o.ReceiptPublication = out
		if err != nil {
			return out, err
		}
		o.Status = "committed"
		if err := s.saveOperation(ctx, o); err != nil {
			return out, err
		}
		if err := s.cleanup(ctx, o, true); err != nil {
			return out, err
		}
	}
	return out, err
}

func (s *selected) rollback(ctx context.Context, o *operation) error {
	if o.Proposal.MachineRestore != nil {
		return s.rollbackMachineRestore(ctx, o)
	}
	view, err := s.selectRecovery(ctx, o)
	if err != nil {
		return err
	}
	defer view.close()
	if view.pending || view.terminalPresent && view.terminal.Status == "committed" {
		return ErrRecovery
	}
	for _, e := range o.Entries {
		if e.Current != nil && view.protects(*e.Current) {
			return ErrRecovery
		}
	}
	if err := view.check(ctx, s); err != nil {
		return err
	}
	if err := s.rollbackLifecycleLinks(ctx, o); err != nil {
		return err
	}
	for n := len(o.Entries) - 1; n >= 0; n-- {
		if err := view.check(ctx, s); err != nil {
			return err
		}
		e := &o.Entries[n]
		if _, err := s.target.RecoverFixed(ctx, e.Path); err != nil {
			return err
		}
		if e.Removal != nil {
			if err := s.target.RecoverRemovalProof(ctx, *e.Removal); err != nil {
				return err
			}
		}
		if e.Retirement != nil {
			if e.Previous == nil {
				return ErrRecovery
			}
			if err := s.target.RecoverRemovalProof(ctx, *e.Retirement); err != nil {
				return err
			}
			if err := s.target.CheckPublication(ctx, *e.Previous); err != nil {
				if _, e := s.target.EntryKind(e.Path); !errors.Is(e, fs.ErrNotExist) {
					return ErrRecovery
				}
				if err := s.target.RestorePreviousPublication(ctx, *e.Previous, nil); err != nil {
					return err
				}
			}
			continue
		}
		if e.Current == nil {
			continue
		}
		if err := s.target.CheckPublication(ctx, *e.Current); err != nil {
			if e.Previous != nil {
				if s.target.CheckPublication(ctx, *e.Previous) != nil {
					return ErrRecovery
				}
			} else if _, err := s.target.EntryKind(e.Path); !errors.Is(err, fs.ErrNotExist) {
				return ErrRecovery
			}
		} else if e.Previous != nil {
			if err := s.target.RestorePreviousPublication(ctx, *e.Previous, e.Current); err != nil {
				return err
			}
		} else {
			if err := s.target.RemovePublishedWithProof(ctx, *e.Current, s.resourceLimit(e.Path), func(proof safeio.RemovalProof) error {
				e.Removal = &proof
				o.removalObserved = true
				return s.saveOperation(ctx, o)
			}); err != nil {
				return err
			}
		}
	}
	if err := s.restoreLifecycleConversions(ctx, o); err != nil {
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

func (s *selected) cleanup(ctx context.Context, o *operation, committed bool) error {
	if o.Proposal.MachineRestore != nil {
		if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
			return fmt.Errorf("verify machine restoration namespace for cleanup: %w", err)
		}
	}
	if err := s.cleanupLifecycleLinks(ctx, o); err != nil {
		return fmt.Errorf("settle lifecycle link metadata: %w", err)
	}
	view, proofs, err := s.cleanupCandidates(ctx, o, committed)
	if err != nil {
		return fmt.Errorf("select unit cleanup records: %w", err)
	}
	defer view.close()
	for _, proof := range proofs {
		if o.Proposal.MachineRestore != nil {
			if err := s.checkMachineRestoreNamespace(ctx, o); err != nil {
				return err
			}
		}
		if err := view.check(ctx, s); err != nil {
			return err
		}
		if err := s.target.CleanupPublication(ctx, proof); err != nil {
			return fmt.Errorf("settle unit publication metadata: %w", err)
		}
	}
	if !committed {
		return errors.Join(s.checkClaudeAbortedTrees(ctx, o, view.current), s.checkCodexAbortedTrees(ctx, o, view.current), s.checkZcodeAbortedTree(ctx, o, view.current))
	}
	return nil
}

func (s *selected) recover(ctx context.Context, o *operation) (RecoveryOutcome, error) {
	result := RecoveryOutcome{}
	if o == nil {
		return result, nil
	}
	result.TransactionID = o.ID
	result.Status = "pending"
	view, err := s.selectRecovery(ctx, o)
	if err != nil {
		return result, err
	}
	terminalPresent, status, pending := view.terminalPresent, view.terminal.Status, view.pending
	view.close()
	if terminalPresent && !pending {
		if status == "committed" {
			result.Status, result.Committed = "committed", true
			// Existing authenticated terminal bytes establish the decision, not
			// a fresh durability confirmation. Confirm selected domain files on
			// this mutating request before reporting durable recovered commit.
			result, err = s.confirmMachineRecoveryBarriers(ctx, o, digest(encode(o.Proposal)), digest(encode(view.terminal)), result)
			if err != nil {
				return result, err
			}
			return result, s.cleanup(ctx, o, true)
		}
		if o.Status == "rolled-back" {
			result.Status = "rolled-back"
			err := s.cleanup(ctx, o, false)
			if err != nil {
				result.Status = "recovery-required"
			}
			return result, err
		}
	}
	// Fixed retained decisions determine commit; readable candidate bytes do not.
	out, err := s.finishReceipt(ctx, o)
	if out.Committed {
		result.Status, result.Committed, result.Durable = "committed", true, out.Durable
		if s.options.machineMembership != nil {
			result.FreshDurabilityConfirmed = out.Durable
		}
		if err != nil {
			return result, err
		}
		return result, s.cleanup(ctx, o, true)
	}
	if err != nil {
		return result, err
	}
	floor, err := s.floor(ctx)
	if err != nil {
		return result, err
	}
	if floor.ID == o.ID && floor.ReceiptSHA256 == digest(encode(o.Proposal)) {
		o.Status = "committed"
		result.Status, result.Committed = "committed", true
		result, err = s.confirmMachineRecoveryBarriers(ctx, o, floor.ReceiptSHA256, digest(encode(floor)), result)
		if err != nil {
			return result, err
		}
		return result, s.saveOperation(ctx, o)
	}
	if err := s.rollback(ctx, o); err != nil {
		o.Status = "recovery-required"
		_ = s.saveOperation(ctx, o)
		result.Status = "recovery-required"
		return result, err
	}
	result.Status = "rolled-back"
	return result, nil
}

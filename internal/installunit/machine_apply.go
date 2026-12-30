package installunit

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Apply is invoked only after the machine owner durably records its complete
// Before inventory. The same producer selection owns the old target/unit locks
// throughout application and any later compensation; Execute is not reentered.
func (p *MachineParticipant) Apply(ctx context.Context, lease *installcoord.Lease) (out MachineOutcome, returned error) {
	return p.ApplyWithPreparation(ctx, lease, nil, nil)
}

// ApplyWithPreparation lets the machine owner seal a missing Codex project
// target's identity before making it public.
func (p *MachineParticipant) ApplyWithPreparation(ctx context.Context, lease *installcoord.Lease, authorize func(string, safeio.EmptyDirectoryProof) error, afterPublish func() error) (out MachineOutcome, returned error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out = p.outcome
	if out.Result.Format == "" {
		out.Result = Result{Format: Format, Action: p.options.Action, Status: "BLOCKED", Capability: "SKILLS_ONLY", Tool: p.options.Tool, Scope: p.options.Scope, Mode: p.options.Mode, Root: p.options.Root, TargetRoot: p.options.TargetRoot, Postflight: "not-run", RuntimeActivation: "unknown", HostAssociation: "unknown"}
	}
	defer func() {
		if p.preparation != nil {
			if facts, err := p.preparation.Facts(); err == nil {
				out.TargetPreparation = &facts
			} else {
				returned = errors.Join(returned, err)
			}
		}
		if returned != nil && out.Result.Error == "" {
			out.Result.Error = returned.Error()
		}
		if returned != nil && p.applied && out.Result.OperationCommitted {
			out.Result.RecoveryRequired = true
		}
		p.outcome = out
	}()
	if p.closed {
		return out, fs.ErrClosed
	}
	if p.applied {
		return out, p.checkAfter(ctx)
	}
	if err := p.checkCaptured(ctx); err != nil {
		return out, err
	}
	if err := lease.Covers(ctx, p.namespace); err != nil {
		return out, err
	}
	if err := checkMachineAuxiliary(ctx, p.auxiliary, p.options.machineAuxPrepared, lease); err != nil {
		return out, err
	}
	var err error
	if !p.before.Present && (machineCodexProjectRoute(p.options) || p.before.ZCodeNewProfile) {
		if authorize == nil {
			return out, ErrConflict
		}
		p.preparation, err = p.namespace.PreparePublished(ctx, lease, func(proof safeio.EmptyDirectoryProof) error { return authorize("", proof) })
	} else {
		p.preparation, err = p.namespace.PrepareSelected(ctx, lease)
	}
	if err != nil {
		return out, err
	}
	if afterPublish != nil && !p.before.Present && (machineCodexProjectRoute(p.options) || p.before.ZCodeNewProfile) {
		if err := afterPublish(); err != nil {
			return out, err
		}
	}
	for n, target := range p.auxiliary {
		before := p.before.AuxiliaryNamespaces[n]
		if before.Present {
			continue
		}
		if authorize == nil {
			return out, ErrConflict
		}
		issued := false
		prepared, err := target.PreparePublished(ctx, lease, func(proof safeio.EmptyDirectoryProof) error {
			issued = true
			return authorize(before.Path, proof)
		})
		if err != nil {
			if issued {
				out.Result.RecoveryRequired = true
			}
			return out, err
		}
		if p.options.machineAuxPrepared == nil {
			p.options.machineAuxPrepared = map[*installcoord.Target]*installcoord.PreparedTarget{}
		}
		p.options.machineAuxPrepared[target] = prepared
		if p.observed != nil {
			p.observed.options.machineAuxPrepared = p.options.machineAuxPrepared
			if p.observed.machineCodexProject() {
				if err := p.observed.observeCodexProjectConfigs(ctx); err != nil {
					return out, err
				}
			}
		}
	}
	out.UnitPreparation = "attempted"
	p.active, err = selectUnit(machineSelectionContext(ctx, p.preparation), p.options)
	if err != nil {
		return out, err
	}
	out.UnitPreparation = "prepared"
	s := p.active
	if !allLifecycleCopies(s.lifecycle) && len(p.before.CurrentReceipt) != 0 &&
		!emptyRestoredLifecycle(p.current) && !s.machineCopyToLink(p.current) {
		if err := s.checkLinkedMachineTopology(ctx, p.current); err != nil {
			return out, err
		}
	}
	// Selection may have waited for an older producer's target or unit lock.
	// Check the original input versions after that wait; never rebase Before
	// on the now-visible current state.
	if err := p.preparation.Check(ctx); err != nil {
		return out, err
	}
	if err := machineCheckSourceWithOptions(ctx, p.source, p.options); err != nil {
		return out, err
	}
	if p.observed != nil {
		if err := p.checkOriginal(ctx); err != nil {
			return out, err
		}
		if s.binding != p.observed.binding {
			return out, ErrConflict
		}
	} else {
		if err := s.checkInitialMachineBeforeResources(ctx, p.before); err != nil {
			return out, err
		}
	}
	if err := s.checkMachineClaude(ctx, p.before); err != nil {
		return out, err
	}
	if err := s.checkMachineCodex(ctx, p.before); err != nil {
		return out, err
	}
	if err := s.checkMachineCodexProject(ctx, p.before, true); err != nil {
		return out, err
	}
	if err := s.checkMachineZcode(ctx, p.before); err != nil {
		return out, err
	}
	current, raw, err := s.loadCurrent(ctx)
	if err != nil || string(raw) != string(p.before.CurrentReceipt) {
		return out, errors.Join(ErrConflict, err)
	}
	_ = current
	result := Result{Format: Format, Action: p.options.Action, Status: "BLOCKED", Capability: "SKILLS_ONLY", Tool: p.options.Tool, Scope: p.options.Scope, Mode: p.options.Mode, Root: p.options.Root, TargetRoot: p.options.TargetRoot, Postflight: "not-run", RuntimeActivation: "unknown", HostAssociation: "unknown"}
	if machineRuntimeScope(p.options) && !s.runtimeShadow() {
		result.Capability = "ACTIVE_PARTIAL"
		if p.options.Tool == "cursor" {
			result.Capability = "ACTIVE"
		}
	}
	defer func() {
		s.runtimeFeedback(&out.Result)
		s.lifecycleFeedback(&out.Result)
		s.codexProjectFeedback(&out.Result)
		p.outcome = out
	}()
	result, err = executeSelected(ctx, s, result)
	p.applied = true
	out.Result = result
	out.Changed = result.OperationCommitted && result.TransactionID != "" && result.TransactionID != p.current.TransactionID
	out.PriorCommitObserved = result.OperationCommitted && !out.Changed
	out.FreshDurabilityConfirmed = out.Changed && result.Durable
	if result.OperationCommitted {
		op, readErr := s.readOperationReadonly(ctx)
		if readErr != nil || op == nil {
			out.Result.RecoveryRequired = true
			return out, errors.Join(err, ErrRecovery, readErr)
		}
		defer op.wire.close()
		view, readErr := s.selectRecovery(ctx, op)
		if readErr != nil {
			out.Result.RecoveryRequired = true
			return out, errors.Join(err, readErr)
		}
		defer view.close()
		if view.current.TransactionID != result.TransactionID || !view.terminalPresent || view.terminal.Status != "committed" || view.pending {
			out.Result.RecoveryRequired = true
			return out, errors.Join(err, ErrRecovery)
		}
		p.after = view.current
		p.afterWire = view.currentWire
		view.currentWire = nil
	}
	return out, err
}

func (p *MachineParticipant) checkAfter(ctx context.Context) error {
	if p.closed {
		return fs.ErrClosed
	}
	if p.active == nil || !p.applied {
		return ErrConflict
	}
	if err := checkMachineAuxiliary(ctx, p.auxiliary, p.options.machineAuxPrepared, nil); err != nil {
		return err
	}
	if err := p.active.checkRoots(ctx, true); err != nil {
		return err
	}
	if p.afterWire == nil || p.afterWire.version == nil {
		return ErrRecovery
	}
	if err := p.afterWire.version.Check(ctx, p.active.home, p.active.currentPath); err != nil {
		return err
	}
	if err := p.active.verifyReceipt(ctx, p.after); err != nil {
		return err
	}
	if retired := p.after.CursorRetirement; p.options.MachineRoleDemotion && retired != nil {
		if err := p.active.target.CheckPublication(ctx, *retired); err != nil {
			return err
		}
	}
	op, err := p.active.readOperationReadonly(ctx)
	if err != nil || op == nil {
		return errors.Join(ErrRecovery, err)
	}
	defer op.wire.close()
	if op.ID != p.after.TransactionID {
		return ErrRecovery
	}
	// Retain the original producer's bounded directory fence as well as its
	// exact named resource proofs. Unknown residuals stay preserved and block
	// a false compensated terminal or an unsafe later ordinary retry.
	return p.active.checkDirectories(ctx, op, true)
}

// Finalize rechecks the issued output under the still-held producer locks.
// Close separately exposes every release error to the machine owner.
func (p *MachineParticipant) Finalize(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return fs.ErrClosed
	}
	if !p.applied {
		return p.checkCaptured(ctx)
	}
	return p.checkAfter(ctx)
}

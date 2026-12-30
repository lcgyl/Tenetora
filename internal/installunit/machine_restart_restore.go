package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"

	"github.com/lcgyl/tenetora/internal/installcoord"
)

// Restore the original controller after an issued attempt has aborted and
// its business Before is verified. The aborted immutable intent and decision
// remain in history. The next machine plan sees the original committed unit.
func (r *MachineRestart) restorePriorController(ctx context.Context, s *selected, aborted *operation) error {
	if aborted.Status != "rolled-back" || len(r.before.CurrentReceipt) == 0 {
		return nil
	}
	if !bytes.Equal(aborted.PreviousReceipt, r.before.CurrentReceipt) || aborted.wire == nil {
		return ErrRecovery
	}
	prior, err := s.decodeOperation(r.before.OperationRaw)
	if err != nil || prior.ID != r.beforeCurrentID(s) || !bytes.Equal(encode(prior.Proposal), r.before.CurrentReceipt) {
		return errors.Join(ErrRecovery, err)
	}
	if err := r.checkBasic(ctx); err != nil {
		return err
	}
	return saveWire(ctx, s.home, s.operationPath, &aborted.wire, r.before.OperationRaw)
}

// Restore settles this unit to the authenticated original managed Before.
// It retains actual producer locks until Close. No-op restoration does not
// claim an installation commit, new durability, or directory deletion.
func (r *MachineRestart) Restore(ctx context.Context, lease *installcoord.Lease) (out MachineOutcome, returned error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out = r.outcome
	defer func() {
		if returned != nil {
			out.Result.RecoveryRequired = true
			out.Result.Error = returned.Error()
		} else if r.restored {
			out.Result.RecoveryRequired = false
			out.Result.Error = ""
		}
		r.outcome = out
	}()
	if r.closed {
		return out, fs.ErrClosed
	}
	if r.restored {
		if err := r.checkBasic(ctx); err != nil {
			return out, err
		}
		if r.participant != nil {
			return out, r.participant.Finalize(ctx)
		}
		if r.active != nil {
			return out, r.verifyOriginalFiles(ctx, r.active)
		}
		if r.selected != nil {
			return out, r.verifyOriginalFiles(ctx, r.selected)
		}
		return out, nil
	}
	if r.participant != nil {
		// Own partially published compensation retains its original producer
		// and locks. Resume that exact state; selecting again would either
		// reject our own progress or wait on locks that this object still holds.
		if err := r.checkBasic(ctx); err != nil {
			return out, err
		}
		if err := lease.Covers(ctx, r.target); err != nil {
			return out, err
		}
		if r.prepared == nil {
			return out, ErrRecovery
		}
		if err := r.prepared.Check(ctx); err != nil {
			return out, err
		}
		var err error
		out, err = r.participant.Compensate(ctx)
		if err != nil {
			return out, err
		}
		if !out.Compensated {
			return out, ErrRecovery
		}
		if err := r.participant.Finalize(ctx); err != nil {
			return out, err
		}
		r.state, r.restored = "restored", true
		return out, nil
	}
	if r.active != nil {
		// An early consumed attempt has no transfer-ready participant. Keep
		// its handles for Close, never overwrite/reacquire them. A fresh CLI
		// invocation selects the same authenticated journal and resumes it.
		return out, errors.Join(ErrRecovery, errors.New("retained producer selection requires Close and a new restart selection"))
	}
	if err := r.checkSelected(ctx); err != nil {
		return out, err
	}
	if err := lease.Covers(ctx, r.target); err != nil {
		return out, err
	}
	if err := checkMachineAuxiliary(ctx, r.auxiliary, nil, lease); err != nil {
		return out, err
	}
	for _, target := range r.auxiliary {
		facts, err := target.Facts()
		if err != nil {
			return out, err
		}
		proof, issued := r.auxiliaryIssued[facts.Path]
		if issued && !facts.Present {
			if err := settleMachineAuxiliaryStage(ctx, lease, target, facts, proof, r.membership.check); err != nil {
				return out, err
			}
		}
	}
	out.Result.Error = ""
	if r.selected == nil {
		// Original target is still absent. The lease and original ancestor
		// are retained; there is no producer journal or public file to mutate.
		r.restored = true
		return out, nil
	}
	if r.state == "original-empty" {
		if err := r.verifyOriginalFiles(ctx, r.selected); err != nil {
			return out, err
		}
		r.restored = true
		return out, nil
	}
	var err error
	if r.prepared == nil {
		r.prepared, err = r.target.Prepare(ctx, lease)
		if err != nil {
			return out, err
		}
	} else if err := r.prepared.Check(ctx); err != nil {
		return out, err
	}
	options := r.options
	priorCheckpoint := options.Checkpoint
	options.Checkpoint = func(ctx context.Context, phase string) error {
		if err := r.checkBasic(ctx); err != nil {
			return err
		}
		if err := r.prepared.Check(ctx); err != nil {
			return err
		}
		// These points surround the producer waits and precede its controller
		// recovery. Later own updates legitimately replace the captured wires.
		if phase == "before-target-lock" || phase == "machine-unit-private-prepared" {
			if err := r.checkSelected(ctx); err != nil {
				return err
			}
		}
		if priorCheckpoint != nil {
			return priorCheckpoint(ctx, phase)
		}
		return nil
	}
	// The selected producer must bind its actual target metadata to the
	// retained prepared namespace before any preparation or producer wait.
	r.active, err = selectUnit(machineSelectionContext(ctx, r.prepared), options)
	if err != nil {
		return out, err
	}
	s := r.active
	if s.binding != r.selected.binding {
		return out, ErrConflict
	}
	if err := r.prepared.Check(ctx); err != nil {
		return out, err
	}
	op, err := s.readOperationReadonly(ctx)
	if err != nil || op == nil {
		return out, errors.Join(ErrRecovery, err)
	}
	defer func() {
		if op != nil {
			op.wire.close()
		}
	}()
	view, state, err := r.qualifyOperation(ctx, s, op)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, closeRestartView(view)) }()
	r.state = state
	if state == "original" {
		if err := r.verifyOriginalFiles(ctx, s); err != nil {
			return out, err
		}
		if err := r.restorePriorController(ctx, s, op); err != nil {
			return out, err
		}
		r.restored = true
		out.PriorCommitObserved = len(r.before.CurrentReceipt) != 0
		return out, nil
	}
	if state == "issued-pending" {
		if err := r.membership.check(ctx); err != nil {
			return out, err
		}
		recovered, err := s.recover(ctx, op)
		out.Result.Recovery = &recovered
		out.Result.RecoveryStatus = recovered.Status
		out.Result.OperationCommitted = recovered.Committed
		out.Result.Durable = recovered.Durable
		out.FreshDurabilityConfirmed = out.FreshDurabilityConfirmed || recovered.FreshDurabilityConfirmed || recovered.Committed && recovered.Durable
		out.Changed = recovered.Committed
		if err != nil {
			return out, err
		}
		view.close()
		view = nil
		if !recovered.Committed {
			if err := r.verifyOriginalFiles(ctx, s); err != nil {
				return out, err
			}
			if err := r.restorePriorController(ctx, s, op); err != nil {
				return out, err
			}
			r.state, r.restored = "original-rolled-back", true
			out.Result.RecoveryRequired = false
			return out, nil
		}
		op.wire.close()
		op, err = s.readOperationReadonly(ctx)
		if err != nil || op == nil {
			return out, errors.Join(ErrRecovery, err)
		}
		view, state, err = r.qualifyOperation(ctx, s, op)
		if err != nil || state != "issued" {
			return out, errors.Join(ErrRecovery, err)
		}
		r.state = state
	}
	if err := checkpoint(ctx, s.options, "machine-restart-before-participant"); err != nil {
		return out, err
	}
	var prior receipt
	if len(r.before.CurrentReceipt) > 0 {
		prior, err = s.decodeReceipt(r.before.CurrentReceipt)
		if err != nil {
			return out, err
		}
	}
	p := &MachineParticipant{options: options, before: r.before, namespace: r.target, auxiliary: r.auxiliary, active: s, current: prior, inputs: r.originalInputs(), applied: true}
	r.participant = p
	out.Changed = true
	out.PriorCommitObserved = true
	out.Result.OperationCommitted = true
	// Read-only selection starts unconfirmed; a preceding recover may have
	// actually completed fresh barriers. Preserve that already known fact.
	out.Result.Status = "FULL"
	out.Result.Postflight = "pass"
	out.Result.Version = r.before.DesiredSource.Version
	out.Result.RecoveryRequired = false
	if state == "issued" {
		p.after = view.current
		p.afterWire = view.currentWire
		view.currentWire = nil
		out.Result.TransactionID = p.after.TransactionID
	} else if state == "restoration" || state == "restored" {
		issued, _, err := s.machineRestorePair(op.Proposal.MachineRestore)
		if err != nil {
			return out, err
		}
		p.after = issued
		out.Result.TransactionID = issued.TransactionID
		p.compensation = op
		op = nil // The participant now owns the original selected operation.
		p.compensationReceipt = view.pending || state == "restored"
		p.afterWire = view.currentWire
		view.currentWire = nil
		if view.pending {
			p.afterWire = &wire{path: s.currentPath, raw: slices.Clone(p.compensation.PreviousReceipt), present: true}
		}
	} else {
		return out, ErrRecovery
	}
	p.outcome = out
	out, err = p.Compensate(ctx)
	if err != nil {
		return out, err
	}
	if !out.Compensated {
		return out, ErrRecovery
	}
	if err := p.Finalize(ctx); err != nil {
		return out, err
	}
	r.state, r.restored = "restored", true
	return out, nil
}

package installunit

import (
	"bytes"
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Complete domain durability requires both canonical files. The optional
// machine fact records a real individual barrier even if a later one fails.
func (s *selected) confirmMachineRecoveryBarriers(ctx context.Context, o *operation, currentSHA, terminalSHA string, result RecoveryOutcome) (RecoveryOutcome, error) {
	bound := s.options.machineMembership != nil
	if bound {
		if err := checkpoint(ctx, s.options, "machine-recovery-before-current-barrier"); err != nil {
			return result, err
		}
	}
	if err := s.home.ConfirmFileDurable(ctx, s.currentPath, currentSHA, maxMetadataBytes); err != nil {
		return result, err
	}
	if bound {
		result.FreshDurabilityConfirmed = true
		if err := checkpoint(ctx, s.options, "machine-recovery-before-terminal-barrier"); err != nil {
			return result, err
		}
	}
	if err := s.home.ConfirmFileDurable(ctx, s.terminalPath(o.ID), terminalSHA, maxMetadataBytes); err != nil {
		return result, err
	}
	result.Durable = true
	if bound {
		if err := checkpoint(ctx, s.options, "machine-recovery-after-barriers"); err != nil {
			return result, err
		}
	}
	return result, nil
}

// A historical committed terminal cannot discharge unfinished barriers. All
// retries use the same retained producer and canonical recover path, including
// already-compensated decisions with a previous durability/cleanup failure.
func (p *MachineParticipant) recoverCommittedCompensation(ctx context.Context, out MachineOutcome) (MachineOutcome, error) {
	if err := p.retainCommittedCompensationCurrent(ctx); err != nil {
		return out, err
	}
	current := p.afterWire
	check := func(ctx context.Context) error {
		return current.version.Check(ctx, p.active.home, p.active.currentPath)
	}
	priorCheckpoint := p.active.options.Checkpoint
	p.active.options.Checkpoint = func(ctx context.Context, phase string) error {
		if err := check(ctx); err != nil {
			return err
		}
		if priorCheckpoint != nil {
			if err := priorCheckpoint(ctx, phase); err != nil {
				return err
			}
		}
		return check(ctx)
	}
	defer func() { p.active.options.Checkpoint = priorCheckpoint }()
	recovered, err := p.active.recover(ctx, p.compensation)
	out.CompensationCommitted = out.CompensationCommitted || recovered.Committed
	out.CompensationDurable = out.CompensationDurable || recovered.Committed && recovered.Durable
	out.FreshDurabilityConfirmed = out.FreshDurabilityConfirmed || recovered.FreshDurabilityConfirmed || recovered.Committed && recovered.Durable
	err = errors.Join(err, check(ctx))
	if err != nil || !recovered.Committed || !recovered.Durable {
		return out, errors.Join(ErrRecovery, err)
	}
	return p.finishCompensation(ctx, out, safeio.FixedOutcome{Committed: true, Durable: recovered.Durable}, nil)
}

// A historical restored receipt is already selected and remains the same
// native input across failed barriers. A prior desired receipt may instead
// have been replaced by this producer's canonical restoration; qualify that
// exact committed proposal and retain its current version once, before any
// recovery/barrier work. Subsequent retries never rebase that witness.
func (p *MachineParticipant) retainCommittedCompensationCurrent(ctx context.Context) error {
	proposal := encode(p.compensation.Proposal)
	if p.afterWire != nil && bytes.Equal(p.afterWire.raw, proposal) {
		if !p.afterWire.present || p.afterWire.version == nil {
			return ErrRecovery
		}
		return p.afterWire.version.Check(ctx, p.active.home, p.active.currentPath)
	}
	view, err := p.active.selectRecovery(ctx, p.compensation)
	if err != nil {
		return err
	}
	defer view.close()
	if view.pending || !view.terminalPresent || view.terminal.Status != "committed" || !bytes.Equal(view.currentRaw, proposal) || view.currentWire == nil || view.currentWire.version == nil {
		return ErrRecovery
	}
	if err := view.check(ctx, p.active); err != nil {
		return err
	}
	if err := closeTransferWire(p.afterWire); err != nil {
		return err
	}
	p.afterWire, view.currentWire = view.currentWire, nil
	return p.afterWire.version.Check(ctx, p.active.home, p.active.currentPath)
}

// The callback still rejects publication on every error. Only a positively
// machine-bound proof may have escaped through its operation save, so retain
// exactly that proposal after the save attempt, including a late error.
func (s *selected) recordMachinePublication(ctx context.Context, o *operation, proof safeio.PublicationProof, phase string) error {
	err := s.saveOperation(ctx, o)
	if s.options.machineMembership == nil {
		return err
	}
	if err == nil {
		err = checkpoint(ctx, s.options, phase+proof.Path)
	}
	return safeio.RetainIssuedPublication(proof, err)
}

package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// The descriptor is only a discovery hint until its exact publication is
// authenticated by the original native control stream named in its body.
type machineControlDescriptor struct {
	Format      string                   `json:"format"`
	Operation   string                   `json:"operation"`
	BeforeSHA   string                   `json:"before_sha256"`
	BeforeProof safeio.PublicationProof  `json:"before_proof"`
	Stream      safeio.ControlJournalRef `json:"stream"`
	SlotBefore  *safeio.PublicationProof `json:"slot_before,omitempty"`
}

type machineSlotTransition struct {
	Before *safeio.PublicationProof
	After  safeio.PublicationProof
}

func (j *machineJournal) controlCheckpoint(ctx context.Context, phase string) error {
	if j.checkpoint != nil {
		return j.checkpoint(ctx, phase)
	}
	return ctx.Err()
}

func (j *machineJournal) createDescriptor(ctx context.Context) error {
	if j.streamRef == nil {
		return ErrRecovery
	}
	raw, err := json.Marshal(machineControlDescriptor{machineControlFormat, j.id, j.beforeSHA, j.proof, *j.streamRef, j.slotBefore})
	if err != nil {
		return err
	}
	j.descriptor, err = j.publish(ctx, j.recordPath("descriptor.json"), raw)
	return err
}

// ensureIssued never republishes an immutable public name or accepts matching
// foreign bytes. An absent initial publication is completed with its original
// anchored inode, after the exact producer-issued proposal was authenticated.
func (j *machineJournal) ensureIssued(ctx context.Context, p safeio.PublicationProof) error {
	if j.stream == nil {
		return ErrRecovery
	}
	if err := j.stream.ConfirmDurable(ctx); err != nil {
		return err
	}
	if err := j.qualifyPath(ctx, p.Path); err != nil {
		return err
	}
	outcome, err := j.store.RecoverFixedInitialPublication(ctx, p)
	if err != nil {
		return err
	}
	if !outcome.Committed {
		if err := j.store.RestorePreviousPublication(ctx, p, nil); err != nil {
			return err
		}
	}
	return j.store.ConfirmPublicationDurable(ctx, p, 16*strictjson.MaxBytes)
}

func (j *machineJournal) ensureRecord(ctx context.Context, name string, raw []byte) (safeio.PublicationProof, error) {
	if p, exists := j.publications[name]; exists {
		if p.SHA != digest(raw) {
			return p, ErrRecovery
		}
		return p, j.ensureIssued(ctx, p)
	}
	return j.publish(ctx, name, raw)
}

func (j *machineJournal) recordSlot(ctx context.Context, phase string, transition machineSlotTransition) error {
	raw, err := json.Marshal(machinePublicationEvent{Kind: "control-publication", Phase: phase, Proof: transition.After, Before: transition.Before})
	if err != nil {
		return err
	}
	result, err := j.stream.Append(ctx, raw)
	if err == nil && (!result.Appended || !result.Durable || result.RecoveryRequired) {
		err = ErrRecovery
	}
	if phase == "issued" {
		if result.Appended {
			j.transitions = append(j.transitions, transition)
		}
		return safeio.PublicationReferenceError(transition.After, result, err)
	}
	return err
}

func (j *machineJournal) selectSlot(ctx context.Context, p safeio.PublicationProof) error {
	raw, slot, err := j.store.SelectPublicationInput(ctx, p, j.slotName, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	if j.slot != nil {
		if err := j.slot.Close(); err != nil {
			slot.Close()
			return err
		}
	}
	j.slot, j.slotRaw, j.active = slot, raw, p
	return nil
}

func (j *machineJournal) publishSlot(ctx context.Context, raw []byte, before *safeio.PublicationProof) error {
	if err := j.qualifyPath(ctx, j.slotName); err != nil {
		return err
	}
	var transition machineSlotTransition
	transition.Before = before
	authorize := func(p safeio.PublicationProof) error {
		transition.After = p
		if err := j.recordSlot(ctx, "issued", transition); err != nil {
			return err
		}
		return safeio.RetainIssuedPublication(p, j.controlCheckpoint(ctx, "machine-control-slot-issued"))
	}
	var err error
	if before == nil {
		_, err = publishJournalRecordAuthorized(ctx, j.store, j.slotName, raw, authorize)
	} else {
		if j.slot == nil {
			return ErrRecovery
		}
		err = j.store.ReplaceInput(ctx, j.slotName, before.SHA, 0600, j.slot, raw, 0600, strictjson.MaxBytes, authorize)
	}
	if err != nil {
		return err
	}
	if err := j.controlCheckpoint(ctx, "machine-control-slot-replaced"); err != nil {
		return err
	}
	if err := j.selectSlot(ctx, transition.After); err != nil {
		return err
	}
	return j.recordSlot(ctx, "observed", transition)
}

func (j *machineJournal) resumeSlot(ctx context.Context, transition machineSlotTransition) error {
	if j.stream == nil {
		return ErrRecovery
	}
	if err := j.stream.ConfirmDurable(ctx); err != nil {
		return err
	}
	if transition.After.Path != j.slotName {
		return ErrRecovery
	}
	if err := j.qualifyPath(ctx, j.slotName); err != nil {
		return err
	}
	if transition.Before == nil {
		if err := j.ensureIssued(ctx, transition.After); err != nil {
			return err
		}
	} else {
		if transition.Before.Path != j.slotName {
			return ErrRecovery
		}
		if _, err := j.store.RecoverFixedPublication(ctx, *transition.Before, transition.After); err != nil {
			return err
		}
		if err := j.store.CheckPublication(ctx, transition.After); err != nil {
			if err := j.store.CheckPublication(ctx, *transition.Before); err != nil {
				return err
			}
			if err := j.store.RestorePreviousPublication(ctx, transition.After, transition.Before); err != nil {
				return err
			}
		}
		if err := j.store.ConfirmPublicationDurable(ctx, transition.After, strictjson.MaxBytes); err != nil {
			return err
		}
	}
	if err := j.selectSlot(ctx, transition.After); err != nil {
		return err
	}
	return j.recordSlot(ctx, "observed", transition)
}

// ResumeControls is deliberately mutating and must be called only after the
// caller has qualified the same source, complete Before set and all target
// leases. Selection itself neither settles fixed journals nor creates records.
func (r *restartJournal) ResumeControls(ctx context.Context) error {
	if r == nil || r.journal == nil {
		return ErrRecovery
	}
	j := r.journal
	if len(j.transitions) < 2 {
		// check() may verify an existing activation only after its publication was
		// resumed; an issued anchor alone is deliberately insufficient.
		j.activation = safeio.PublicationProof{}
		if err := j.activate(ctx); err != nil {
			return err
		}
	} else {
		if err := j.resumeSlot(ctx, j.transitions[len(j.transitions)-1]); err != nil {
			return err
		}
		p, ok := r.publications[j.recordPath("activation.json")]
		if !ok {
			return ErrRecovery
		}
		if err := j.ensureIssued(ctx, p); err != nil {
			return err
		}
		j.activation = p
	}
	for _, p := range r.orderedPublications {
		if p.Path == j.recordPath("activation.json") || p.Path == j.recordPath("descriptor.json") {
			continue
		}
		if err := j.ensureIssued(ctx, p); err != nil {
			return err
		}
	}
	if r.terminalProposal != nil {
		r.terminal = r.terminalProposal
		j.terminal = r.publications[j.recordPath("terminal.json")]
		if len(j.transitions) > 1 {
			p, exists := r.publications[j.recordPath("settled.json")]
			if !exists {
				return ErrRecovery
			}
			j.settlement = p
		}
	}
	r.controlsNeedResume = false
	return j.check(ctx)
}

func exactProofInput(ctx context.Context, store *safeio.Store, proof safeio.PublicationProof, raw []byte) bool {
	selected, input, err := store.SelectPublicationInput(ctx, proof, proof.Path, 16*strictjson.MaxBytes)
	if err != nil {
		return false
	}
	return errors.Join(input.Close()) == nil && reflect.DeepEqual(selected, raw)
}

func missingControl(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending)
}

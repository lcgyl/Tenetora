package installmachine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const (
	machineHistoryEventKind = "machine-history-retirement"
	machineHistoryLimit     = 32
)

// The successor authenticates the exact predecessor and its settlement. Only
// discovery names are retired. Recovery and terminal evidence is retained.
type historyPredecessor struct {
	Operation  string                  `json:"operation"`
	Descriptor safeio.PublicationProof `json:"descriptor"`
	Activation safeio.PublicationProof `json:"activation"`
	Terminal   safeio.PublicationProof `json:"terminal"`
	Settlement safeio.PublicationProof `json:"settlement"`
	Slot       safeio.PublicationProof `json:"settled_slot"`
}

type historyRetirement struct {
	Predecessor historyPredecessor
	Removals    [2]historyRemoval
	Complete    bool
}

type historyRemoval struct {
	Proof   safeio.RemovalProof     `json:"proof"`
	Receipt safeio.PublicationProof `json:"receipt"`
}

type historyRetirementEvent struct {
	Kind        string              `json:"kind"`
	Predecessor *historyPredecessor `json:"predecessor,omitempty"`
	Removal     *historyRemoval     `json:"removal,omitempty"`
	Complete    bool                `json:"complete,omitempty"`
}

func (r *machineHistoryRecord) archiveRecord() historyPredecessor {
	return historyPredecessor{r.operation, r.descriptor, r.activation, r.terminal, r.settlement, r.settled}
}

func (r *historyRetirement) accept(raw []byte, j *machineJournal) error {
	var event historyRetirementEvent
	if strictjson.Decode(raw, &event) != nil || event.Kind != machineHistoryEventKind || r.Complete {
		return ErrRecovery
	}
	switch {
	case event.Predecessor != nil && event.Removal == nil && !event.Complete && r.Predecessor.Operation == "":
		p := *event.Predecessor
		id, err := hex.DecodeString(p.Operation)
		if err != nil || len(id) != 16 || p.Operation == j.id || j.slotBefore == nil || !samePublicationVersion(p.Slot, *j.slotBefore) {
			return ErrRecovery
		}
		prefix := j.prefix + p.Operation
		if p.Descriptor.Path != prefix+".descriptor.json" || p.Activation.Path != prefix+".activation.json" ||
			p.Terminal.Path != prefix+".terminal.json" || p.Settlement.Path != prefix+".settled.json" || p.Settlement.SHA != p.Slot.SHA {
			return ErrRecovery
		}
		r.Predecessor = p
	case event.Removal != nil && event.Predecessor == nil && !event.Complete && r.Predecessor.Operation != "":
		proof := event.Removal.Proof
		if safeio.ValidateRemovalProof(proof) != nil || proof.MaxBytes != strictjson.MaxBytes {
			return ErrRecovery
		}
		anchor := event.Removal.Receipt
		if proof.ReceiptFileID == "" && anchor.Path != proof.PrivatePath+".receipt.json" ||
			proof.ReceiptFileID != "" && anchor != (safeio.PublicationProof{}) {
			return ErrRecovery
		}
		switch {
		case matchesHistoryRemoval(proof, r.Predecessor.Activation) && r.Removals[1].Proof.Original == "":
			r.Removals[0] = *event.Removal
		case matchesHistoryRemoval(proof, r.Predecessor.Descriptor) && r.Removals[0].Proof.Original != "":
			r.Removals[1] = *event.Removal
		default:
			return ErrRecovery
		}
	case event.Complete && event.Predecessor == nil && event.Removal == nil && r.Removals[1].Proof.Original != "":
		r.Complete = true
	default:
		return ErrRecovery
	}
	return nil
}

func matchesHistoryRemoval(removal safeio.RemovalProof, publication safeio.PublicationProof) bool {
	return removal.Original == publication.Path && removal.SHA256 == publication.SHA &&
		(removal.FileID == "" || removal.FileID == publication.FileID && removal.ParentID == publication.ParentID && removal.Anchor == publication.Anchor)
}

func (r historyRetirement) check(ctx context.Context, j *machineJournal) error {
	p := r.Predecessor
	if p.Operation == "" {
		return nil
	}
	for _, proof := range []safeio.PublicationProof{p.Descriptor, p.Activation} {
		if err := j.store.CheckPublicationFile(ctx, proof, proof.Anchor); err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	for _, proof := range []safeio.PublicationProof{p.Terminal, p.Settlement} {
		if err := j.store.CheckPublication(ctx, proof); err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	for _, removal := range r.Removals {
		if proof := removal.Receipt; proof.Format != "" {
			if err := j.store.CheckPublicationFile(ctx, proof, proof.Anchor); err != nil {
				return errors.Join(ErrRecovery, err)
			}
		}
	}
	return nil
}

func (r *restartJournal) appendRetirement(ctx context.Context, event historyRetirementEvent) error {
	event.Kind = machineHistoryEventKind
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	next := r.historyRetirement
	if err := next.accept(raw, r.journal); err != nil {
		return err
	}
	result, err := r.journal.stream.Append(ctx, raw)
	if err != nil || !result.Appended || !result.Durable || result.RecoveryRequired {
		return errors.Join(ErrRecovery, err)
	}
	r.historyRetirement = next
	return nil
}

// maintainHistory runs with the domain lease, before admitting a new
// operation. A read-only recovery probe never archives anything.
func (j *machineJournal) maintainHistory(ctx context.Context, limit int) (safeio.PublicationProof, error) {
	var none safeio.PublicationProof
	if limit < 2 {
		return none, ErrRecovery
	}
	history, err := readJournalHistory(ctx, j.store, j.prefix, j.qualify, j.domain)
	if err != nil {
		return none, err
	}
	if pending, err := j.store.PendingFixedPublication(ctx, j.slotName); err != nil || pending {
		return none, errors.Join(ErrRecovery, err)
	}
	if len(history) == 0 {
		if _, err := j.store.EntryKind(j.slotName); !missingControl(err) {
			return none, errors.Join(ErrRecovery, err)
		}
		return none, nil
	}
	ordered, err := orderMachineHistory(history)
	if err != nil {
		return none, err
	}
	head := ordered[len(ordered)-1]
	if !head.complete {
		return none, ErrRecovery
	}
	if err := j.store.CheckPublication(ctx, head.settled); err != nil {
		return none, errors.Join(ErrRecovery, err)
	}
	for i, item := range ordered {
		if item.retirement.Predecessor.Operation != "" && !item.retirement.Complete {
			if i > 1 {
				return none, ErrRecovery
			}
			if err := j.archivePredecessor(ctx, head.settled, item, item.retirement.Predecessor); err != nil {
				return none, err
			}
			ordered = ordered[i:]
			break
		}
	}
	for len(ordered) >= limit {
		prior, successor := ordered[0], ordered[1]
		if err := j.archivePredecessor(ctx, head.settled, successor, prior.archiveRecord()); err != nil {
			return none, err
		}
		ordered = ordered[1:]
	}
	return head.settled, nil
}

func (j *machineJournal) archivePredecessor(ctx context.Context, head safeio.PublicationProof, successor *machineHistoryRecord, previous historyPredecessor) (returned error) {
	r, err := loadJournalDescriptor(ctx, j.store, j.prefix, successor.descriptor.Path, j.qualify, j.domain)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, r.close()) }()
	if *r.historyRecord(ctx) != *successor {
		return ErrRecovery
	}
	guard := func() error {
		return errors.Join(j.store.CheckPublication(ctx, head), j.store.CheckPublication(ctx, successor.descriptor),
			r.journal.stream.Check(ctx), r.historyRetirement.check(ctx, r.journal))
	}
	if err := guard(); err != nil {
		return errors.Join(ErrRecovery, err)
	}
	if r.historyRetirement.Predecessor.Operation == "" {
		if err := r.appendRetirement(ctx, historyRetirementEvent{Predecessor: &previous}); err != nil {
			return err
		}
	}
	for index, proof := range []safeio.PublicationProof{previous.Activation, previous.Descriptor} {
		if err := j.qualifyPath(ctx, proof.Path); err != nil {
			return err
		}
		discard := func(removal safeio.RemovalProof) error {
			return errors.Join(j.qualifyPath(ctx, proof.Path), guard(), j.store.CheckPublicationFile(ctx, proof, removal.PrivatePath+"/value"))
		}
		if pending := r.historyRetirement.Removals[index]; pending.Proof.Original != "" {
			captured := func() error { return discard(pending.Proof) }
			if err := j.store.RecoverPublishedRemoval(ctx, pending.Proof, pending.Receipt, captured); err != nil {
				return errors.Join(ErrRecovery, err)
			}
		}
		_, err := j.store.EntryKind(proof.Path)
		if missingControl(err) && r.historyRetirement.Removals[index].Proof.Original != "" {
			continue
		}
		if err != nil {
			return errors.Join(ErrRecovery, err)
		}
		var issued safeio.RemovalProof
		if err := j.store.RemovePublishedWithAnchoredReceipt(ctx, proof, strictjson.MaxBytes, func(removal safeio.RemovalProof, receipt safeio.PublicationProof) error {
			issued = removal
			return r.appendRetirement(ctx, historyRetirementEvent{Removal: &historyRemoval{removal, receipt}})
		}, func() error { return discard(issued) }); err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	if err := guard(); err != nil {
		return errors.Join(ErrRecovery, err)
	}
	return r.appendRetirement(ctx, historyRetirementEvent{Complete: true})
}

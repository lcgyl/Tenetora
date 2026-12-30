package installmachine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// restartJournal is selected read-only before any participant restoration.
// A valid control stream supplies original issued proofs, never ownership
// inferred from current matching bytes or from a caller-specified recovery path.
type restartJournal struct {
	journal             *machineJournal
	intent              machineIntent
	domainIntent        any
	publications        map[string]safeio.PublicationProof
	events              []machineEvent
	inputs              []*safeio.InputVersion
	terminal            *terminalDecision
	terminalProposal    *terminalDecision
	orderedPublications []safeio.PublicationProof
	controlsNeedResume  bool
	slotObserved        map[safeio.PublicationProof]bool
	historyRetirement   historyRetirement
}

func (r *restartJournal) close() (err error) {
	if r == nil {
		return nil
	}
	for _, selected := range r.inputs {
		err = errors.Join(err, selected.Close())
	}
	r.inputs = nil
	return errors.Join(err, r.journal.close())
}

func readMachineHistory(ctx context.Context, store *safeio.Store, prefix string, qualify func(context.Context, string) error) ([]*machineHistoryRecord, error) {
	return readJournalHistory(ctx, store, prefix, qualify, journalIntentDomain{})
}
func readJournalHistory(ctx context.Context, store *safeio.Store, prefix string, qualify func(context.Context, string) error, domain journalIntentDomain) ([]*machineHistoryRecord, error) {
	domain, err := domain.resolved()
	if err != nil {
		return nil, err
	}

	if prefix == "" || len(prefix) > 120 || strings.ContainsAny(prefix, "/\\\x00\r\n") {
		return nil, ErrRecovery
	}
	names, err := readMachineJournalNames(ctx, store, prefix, qualify)
	if err != nil {
		return nil, err
	}
	descriptors := make(map[string]bool, len(names))
	for _, name := range names {
		if operation, ok := strings.CutSuffix(name, ".descriptor.json"); ok {
			descriptors[operation] = true
		}
	}
	var history []*machineHistoryRecord
	for _, name := range names {
		if operation, ok := strings.CutSuffix(name, ".activation.json"); ok {
			if !descriptors[operation] {
				return nil, ErrRecovery
			}
			continue
		}
		r, err := loadJournalDescriptor(ctx, store, prefix, name, qualify, domain)
		if err != nil {
			return nil, err
		}
		history = append(history, r.historyRecord(ctx))
		// Historical records need only retain their validated lineage. Keep
		// participant handles open only for the selected recovery operation.
		if err := r.close(); err != nil {
			return nil, err
		}
	}
	return history, nil
}

func selectRestartJournal(ctx context.Context, store *safeio.Store, prefix string, qualify func(context.Context, string) error) (*restartJournal, error) {
	return selectJournalForDomain(ctx, store, prefix, qualify, journalIntentDomain{})
}
func selectJournalForDomain(ctx context.Context, store *safeio.Store, prefix string, qualify func(context.Context, string) error, domain journalIntentDomain) (out *restartJournal, returned error) {

	history, err := readJournalHistory(ctx, store, prefix, qualify, domain)
	if err != nil {
		return nil, err
	}
	pending, err := store.PendingFixedPublication(ctx, prefix+"active.json")
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		_, slot, err := store.SelectInput(ctx, prefix+"active.json", strictjson.MaxBytes, safeio.InputPrivateState)
		if slot != nil {
			slot.Close()
		}
		if missingControl(err) && !pending {
			return nil, nil
		}
		return nil, errors.Join(ErrRecovery, err)
	}
	// Exact predecessor native identities form one bounded linear history. A
	// replayed old slot cannot select an older operation over its successor.
	ordered, err := orderMachineHistory(history)
	if err != nil {
		return nil, err
	}
	head := ordered[len(ordered)-1]
	if head.complete && !pending && store.CheckPublication(ctx, head.settled) == nil {
		return nil, nil
	}
	latest, err := loadJournalDescriptor(ctx, store, prefix, head.descriptor.Path, qualify, domain)
	if err != nil {
		return nil, err
	}
	defer func() {
		if out == nil {
			returned = errors.Join(returned, latest.close())
		}
	}()
	if *latest.historyRecord(ctx) != *head {
		return nil, ErrRecovery
	}
	j := latest.journal
	if len(j.transitions) == 0 {
		if pending {
			return nil, ErrRecovery
		}
		if j.slotBefore != nil {
			if err := j.selectSlot(ctx, *j.slotBefore); err != nil {
				return nil, errors.Join(ErrRecovery, err)
			}
		} else if _, err := store.EntryKind(j.slotName); !missingControl(err) {
			return nil, ErrRecovery
		}
	}
	if len(j.transitions) > 0 && !pending {
		last := j.transitions[len(j.transitions)-1]
		if store.CheckPublication(ctx, last.After) == nil {
			if err := j.selectSlot(ctx, last.After); err != nil {
				return nil, err
			}
		} else if latest.slotObserved[last.After] {
			return nil, ErrRecovery
		} else if last.Before != nil && store.CheckPublication(ctx, *last.Before) == nil {
			if err := j.selectSlot(ctx, *last.Before); err != nil {
				return nil, err
			}
		} else if last.Before == nil {
			if _, err := store.EntryKind(j.slotName); !missingControl(err) {
				return nil, ErrRecovery
			}
		} else {
			return nil, ErrRecovery
		}
	}
	latest.controlsNeedResume = true
	return latest, nil
}

type machineHistoryRecord struct {
	operation         string
	descriptor        safeio.PublicationProof
	activation        safeio.PublicationProof
	activationPresent bool
	terminal          safeio.PublicationProof
	settlement        safeio.PublicationProof
	before            safeio.PublicationProof
	settled           safeio.PublicationProof
	complete          bool
	retirement        historyRetirement
}

func (r *restartJournal) historyRecord(ctx context.Context) *machineHistoryRecord {
	j := r.journal
	record := &machineHistoryRecord{operation: j.id, descriptor: j.descriptor, terminal: j.terminal,
		activation: r.publications[j.recordPath("activation.json")], activationPresent: j.activation.Format != "",
		retirement: r.historyRetirement}
	if j.slotBefore != nil {
		record.before = *j.slotBefore
	}
	if len(j.transitions) == 2 {
		record.settled = j.transitions[1].After
		settled, ok := r.publications[j.recordPath("settled.json")]
		record.settlement = settled
		record.complete = r.terminal != nil && ok && settled.SHA == record.settled.SHA &&
			j.store.CheckPublication(ctx, settled) == nil && j.store.CheckPublication(ctx, j.terminal) == nil
	}
	return record
}

func orderMachineHistory(history []*machineHistoryRecord) ([]*machineHistoryRecord, error) {
	settled := make(map[safeio.PublicationProof]*machineHistoryRecord, len(history))
	for _, item := range history {
		if item.settled.Format == "" {
			continue
		}
		key := publicationVersionKey(item.settled)
		if settled[key] != nil {
			return nil, ErrRecovery
		}
		settled[key] = item
	}
	predecessors := make(map[*machineHistoryRecord]*machineHistoryRecord, len(history))
	successors := make(map[*machineHistoryRecord]bool, len(history))
	for _, item := range history {
		if item.before.Format == "" {
			continue
		}
		prior := settled[publicationVersionKey(item.before)]
		if prior == nil && item.retirement.Removals[1].Proof.Original != "" {
			continue
		}
		if prior == nil || prior == item || successors[prior] {
			return nil, ErrRecovery
		}
		if item.retirement.Predecessor.Operation != "" && (item.retirement.Complete || item.retirement.Predecessor != prior.archiveRecord()) {
			return nil, ErrRecovery
		}
		predecessors[item], successors[prior] = prior, true
	}
	var head *machineHistoryRecord
	for _, item := range history {
		if !successors[item] {
			if head != nil {
				return nil, ErrRecovery
			}
			head = item
		}
	}
	ordered := make([]*machineHistoryRecord, len(history))
	item := head
	for n := len(ordered) - 1; n >= 0; n-- {
		if item == nil {
			return nil, ErrRecovery
		}
		ordered[n], item = item, predecessors[item]
	}
	if item != nil {
		return nil, ErrRecovery
	}
	for i, item := range ordered {
		if i == len(ordered)-1 && !item.complete {
			continue
		}
		if !item.complete {
			return nil, ErrRecovery
		}
		if !item.activationPresent && (i+1 == len(ordered) || ordered[i+1].retirement.Removals[0].Proof.Original != item.activation.Path) {
			return nil, ErrRecovery
		}
	}
	return ordered, nil
}

func publicationVersionKey(proof safeio.PublicationProof) safeio.PublicationProof {
	proof.Anchor, proof.Temporary = "", ""
	return proof
}

func samePublicationVersion(a, b safeio.PublicationProof) bool {
	return a.Format == b.Format && a.Root == b.Root && a.Path == b.Path && a.ParentID == b.ParentID && a.FileID == b.FileID && a.SHA == b.SHA && a.Mode == b.Mode && a.NativeProfile == b.NativeProfile
}

func loadRestartDescriptor(ctx context.Context, store *safeio.Store, prefix, name string, qualify func(context.Context, string) error) (*restartJournal, error) {
	return loadJournalDescriptor(ctx, store, prefix, name, qualify, journalIntentDomain{})
}
func loadJournalDescriptor(ctx context.Context, store *safeio.Store, prefix, name string, qualify func(context.Context, string) error, domain journalIntentDomain) (out *restartJournal, returned error) {
	domain, err := domain.resolved()
	if err != nil {
		return nil, err
	}

	raw, hint, err := store.SelectInput(ctx, name, strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	defer func() {
		if closeErr := hint.Close(); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if out != nil {
				returned = errors.Join(returned, out.close())
				out = nil
			}
		}
	}()
	var d machineControlDescriptor
	if strictjson.Decode(raw, &d) != nil || d.Format != machineControlFormat {
		return nil, ErrRecovery
	}
	id, err := hex.DecodeString(d.Operation)
	if err != nil || len(id) != 16 || name != prefix+d.Operation+".descriptor.json" {
		return nil, ErrRecovery
	}
	j := &machineJournal{store: store, id: d.Operation, prefix: prefix, beforeSHA: d.BeforeSHA, proof: d.BeforeProof, slotName: prefix + "active.json", qualify: qualify, slotBefore: d.SlotBefore, streamRef: &d.Stream, domain: domain}
	selection := &restartJournal{journal: j, publications: map[string]safeio.PublicationProof{}, slotObserved: map[safeio.PublicationProof]bool{}}
	out = selection
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, selection.close())
		}
	}()
	j.beforePath = j.recordPath("before.json")
	if j.proof.Path != j.beforePath || j.proof.SHA != j.beforeSHA || d.Stream.HeaderProof.Path != j.recordPath("control.jsonl") {
		return nil, ErrRecovery
	}
	if d.SlotBefore != nil && d.SlotBefore.Path != j.slotName {
		return nil, ErrRecovery
	}
	stream, err := store.OpenControlJournal(ctx, d.Stream)
	if err != nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	j.stream = stream
	selected, err := stream.Read(ctx)
	if err != nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	var header machineControlHeader
	if strictjson.Decode(selected.Header, &header) != nil || header != (machineControlHeader{machineControlFormat, j.id, j.beforeSHA, j.proof}) {
		return nil, ErrRecovery
	}
	for _, entry := range selected.Entries {
		var kind struct{ Kind string }
		if json.Unmarshal(entry.Payload, &kind) != nil {
			return nil, ErrRecovery
		}
		if kind.Kind == machineHistoryEventKind {
			if len(j.transitions) != 2 {
				return nil, ErrRecovery
			}
			if err := out.historyRetirement.accept(entry.Payload, j); err != nil {
				return nil, err
			}
			continue
		}
		if out.historyRetirement.Predecessor.Operation != "" {
			return nil, ErrRecovery
		}
		var event machinePublicationEvent
		if strictjson.Decode(entry.Payload, &event) != nil || event.Kind != "control-publication" || event.Phase != "issued" && event.Phase != "observed" {
			return nil, ErrRecovery
		}
		p := event.Proof
		if p.Path == j.slotName {
			transition := machineSlotTransition{event.Before, p}
			if event.Phase == "issued" {
				if len(j.transitions) >= 2 {
					return nil, ErrRecovery
				}
				expected := d.SlotBefore
				if len(j.transitions) > 0 {
					previous := j.transitions[len(j.transitions)-1].After
					expected = &previous
				}
				if !reflect.DeepEqual(expected, event.Before) {
					return nil, ErrRecovery
				}
				j.transitions = append(j.transitions, transition)
			} else {
				if len(j.transitions) == 0 || !reflect.DeepEqual(j.transitions[len(j.transitions)-1], transition) {
					return nil, ErrRecovery
				}
				out.slotObserved[p] = true
			}
			continue
		}
		if !strings.HasPrefix(p.Path, j.prefix+j.id+".") || event.Before != nil {
			return nil, ErrRecovery
		}
		if prior, exists := out.publications[p.Path]; exists && prior != p {
			return nil, ErrRecovery
		}
		if _, exists := out.publications[p.Path]; !exists {
			out.orderedPublications = append(out.orderedPublications, p)
		}
		out.publications[p.Path] = p
	}
	j.publications = out.publications
	descriptor, ok := out.publications[name]
	if !ok || descriptor.SHA != digest(raw) || !exactProofInput(ctx, store, descriptor, raw) {
		return nil, ErrRecovery
	}
	j.descriptor = descriptor
	if d.SlotBefore != nil {
		_, input, err := store.SelectPublicationAnchorInput(ctx, *d.SlotBefore, strictjson.MaxBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, input)
	}
	beforeRaw, before, err := store.SelectPublicationInput(ctx, j.proof, j.beforePath, 16*strictjson.MaxBytes)
	if err != nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	j.before = before
	var index beforeIndex
	if err := strictjson.DecodeBounded(beforeRaw, &index, 16*strictjson.MaxBytes); err != nil || index.Format != journalFormat || index.Operation != j.id || digest(beforeRaw) != j.beforeSHA || len(index.Entries) == 0 {
		return nil, errors.Join(ErrRecovery, err)
	}
	keys := map[string]bool{}
	for n, ref := range index.Entries {
		if ref.Key == "" || keys[ref.Key] || ref.Path != j.recordPath(fmt.Sprintf("before-%08d.json", n)) || ref.Proof.Path != ref.Path || ref.SHA256 != ref.Proof.SHA || ref.Size <= 0 || ref.Size > 16*strictjson.MaxBytes {
			return nil, ErrRecovery
		}
		payload, input, err := store.SelectPublicationInput(ctx, ref.Proof, ref.Path, 16*strictjson.MaxBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, input)
		if !json.Valid(payload) || len(payload) != ref.Size || digest(payload) != ref.SHA256 {
			return nil, ErrRecovery
		}
		keys[ref.Key] = true
	}
	j.snapshots, j.previous = index.Entries, j.beforeSHA
	intentRaw, intentInput, err := store.SelectInput(ctx, j.recordPath("intent.json"), strictjson.MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	out.inputs = append(out.inputs, intentInput)
	if digest(intentRaw) != index.IntentSHA {
		return nil, ErrRecovery
	}
	if err := domain.decodeIntent(out, intentRaw); err != nil {
		return nil, err
	}
	if proof, ok := out.publications[j.recordPath("activation.json")]; ok {
		activationRaw, activationInput, err := store.SelectPublicationAnchorInput(ctx, proof, strictjson.MaxBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, activationInput)
		var activation activeOperation
		if len(j.transitions) == 0 || strictjson.Decode(activationRaw, &activation) != nil || activation.Format != journalFormat || activation.Operation != j.id || activation.BeforeSHA != j.beforeSHA || activation.BeforeProof != j.proof || activation.ActiveProof != j.transitions[0].After || activation.Settled || !reflect.DeepEqual(activation.Stream, j.streamRef) {
			return nil, ErrRecovery
		}
		if store.CheckPublication(ctx, proof) == nil {
			j.activation = proof
		}
	}
	for sequence := uint64(1); ; sequence++ {
		name := j.recordPath(fmt.Sprintf("event-%08d.json", sequence))
		proof, exists := out.publications[name]
		if !exists {
			break
		}
		payload, input, err := store.SelectPublicationAnchorInput(ctx, proof, MaxUpgradeResultBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, input)
		var event machineEvent
		if strictjson.DecodeBounded(payload, &event, MaxUpgradeResultBytes) != nil || event.Format != journalFormat || event.Operation != j.id || event.Sequence != sequence || event.Previous != j.previous {
			return nil, ErrRecovery
		}
		out.events = append(out.events, event)
		j.sequence, j.previous = sequence, digest(payload)
	}
	if proof, issued := out.publications[j.recordPath("terminal.json")]; issued {
		payload, input, err := store.SelectPublicationAnchorInput(ctx, proof, strictjson.MaxBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, input)
		var terminal terminalDecision
		if strictjson.Decode(payload, &terminal) != nil || terminal.Format != journalFormat || terminal.Operation != j.id || terminal.BeforeSHA != j.beforeSHA || terminal.LastEvent != j.previous || terminal.Decision != "applied" && terminal.Decision != "compensated" {
			return nil, ErrRecovery
		}
		out.terminalProposal = &terminal
		if store.CheckPublication(ctx, proof) == nil {
			j.terminal, out.terminal = proof, &terminal
		}

	}
	for _, p := range out.orderedPublications {
		if _, err := store.EntryKind(p.Path); err == nil {
			if err := store.CheckPublication(ctx, p); err != nil {
				return nil, errors.Join(ErrRecovery, err)
			}
		} else if !missingControl(err) {
			return nil, errors.Join(ErrRecovery, err)
		}
	}
	for name := range out.publications {
		switch name {
		case j.recordPath("descriptor.json"), j.recordPath("activation.json"), j.recordPath("terminal.json"), j.recordPath("settled.json"):
		default:
			if domain.allowExtra != nil && domain.allowExtra(out, name) {
				continue
			}
			found := false
			for n := uint64(1); n <= j.sequence; n++ {
				if name == j.recordPath(fmt.Sprintf("event-%08d.json", n)) {
					found = true
					break
				}
			}
			if !found {
				return nil, ErrRecovery
			}
		}
	}
	for n, transition := range j.transitions {
		payload, input, err := store.SelectPublicationAnchorInput(ctx, transition.After, strictjson.MaxBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, input)
		var slot activeOperation
		if strictjson.Decode(payload, &slot) != nil || slot.Format != journalFormat || slot.Operation != j.id || slot.BeforeSHA != j.beforeSHA || slot.BeforeProof != j.proof || !reflect.DeepEqual(slot.Stream, j.streamRef) || slot.Settled != (n == 1) || slot.ActiveProof.Format != "" {
			return nil, ErrRecovery
		}
		if n == 1 {
			terminal, ok := out.publications[j.recordPath("terminal.json")]
			if !ok || slot.TerminalProof != terminal || out.terminalProposal == nil {
				return nil, ErrRecovery
			}
			settlement, ok := out.publications[j.recordPath("settled.json")]
			if !ok || settlement.SHA != transition.After.SHA {
				return nil, ErrRecovery
			}
		} else if slot.TerminalProof.Format != "" {
			return nil, ErrRecovery
		}
	}
	if settlement, ok := out.publications[j.recordPath("settled.json")]; ok {
		payload, input, err := store.SelectPublicationAnchorInput(ctx, settlement, strictjson.MaxBytes)
		if err != nil {
			return nil, errors.Join(ErrRecovery, err)
		}
		out.inputs = append(out.inputs, input)
		var settled activeOperation
		if strictjson.Decode(payload, &settled) != nil || !settled.Settled || settled.Format != journalFormat || settled.Operation != j.id || settled.BeforeSHA != j.beforeSHA || settled.BeforeProof != j.proof || settled.TerminalProof != out.publications[j.recordPath("terminal.json")] || !reflect.DeepEqual(settled.Stream, j.streamRef) {
			return nil, ErrRecovery
		}
		j.settlement = settlement
	}
	if err := out.historyRetirement.check(ctx, j); err != nil {
		return nil, err
	}
	return out, nil
}

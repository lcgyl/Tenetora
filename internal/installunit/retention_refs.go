package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"sort"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type retainedTransaction struct {
	id                       string
	intent                   intent
	terminal                 terminal
	intentWire, terminalWire *wire
}
type transactionReferences struct {
	transactions map[string]bool
	// Target proofs, lifecycle links/backing and captured Before objects remain
	// entirely preserved by this private transaction-metadata collector.
	publications map[string]bool
	inputs       map[string]*wire
	records      []retainedTransaction
	floor        terminal
}

func (r *transactionReferences) close() (returned error) {
	if r != nil {
		for _, w := range r.inputs {
			returned = errors.Join(returned, closeTransferWire(w))
		}
	}
	return returned
}
func (r *transactionReferences) releaseRetired(s *selected, id string) (returned error) {
	for _, name := range []string{s.intentPath(id), s.terminalPath(id)} {
		if w := r.inputs[name]; w != nil {
			returned = errors.Join(returned, closeTransferWire(w))
			delete(r.inputs, name)
		}
	}
	kept := r.records[:0]
	for _, record := range r.records {
		if record.id != id {
			kept = append(kept, record)
		}
	}
	r.records = kept
	return returned
}

// The durable retirement envelope retains these exact original IDs and bytes.
// Release only its two read carriers before moving their parent directory;
// all other reference witnesses remain live and the retired files are selected
// again against the envelope before any removal is authorized.
func (r *transactionReferences) releaseRetirementInputs(ctx context.Context, s *selected, record transactionRetirement) (returned error) {
	for n, f := range record.Files {
		name := path.Join(s.unitDir, "transactions", record.Transaction, f.Name)
		w := r.inputs[name]
		expected := record.IntentRaw
		if n == 1 {
			expected = record.TerminalRaw
		}
		if w == nil || !w.present || !bytes.Equal(w.raw, expected) || digest(w.raw) != f.SHA256 {
			return ErrRecovery
		}
		if w.version != nil {
			facts, err := w.version.Facts()
			if err != nil || facts.NativeID != f.NativeID || facts.SHA256 != f.SHA256 {
				return errors.Join(ErrRecovery, err)
			}
			if err := w.version.Check(ctx, s.home, name); err != nil {
				return err
			}
		}
	}
	for _, f := range record.Files {
		name := path.Join(s.unitDir, "transactions", record.Transaction, f.Name)
		returned = errors.Join(returned, closeTransferWire(r.inputs[name]))
	}
	return returned
}
func (r *transactionReferences) addReceipt(unit string, value receipt) {
	if value.MachineRestore != nil {
		r.addMachineRestore(unit, value.MachineRestore)
	}
	if value.TransactionID != "" {
		r.transactions[unit+"/"+value.TransactionID] = true
	}
	if value.CursorRetirement != nil {
		r.addPublication(*value.CursorRetirement)
	}
	for _, p := range value.Resources {
		r.addPublication(p)
	}
	for _, p := range value.Links {
		r.addLink(p)
	}
	r.addLifecycle(value.Binding.StoreSHA256, value.Lifecycle)
}

func (r *transactionReferences) addPublication(p safeio.PublicationProof) {
	for _, name := range []string{p.Path, p.Anchor, p.Temporary} {
		if name != "" {
			r.publications[p.Root+"/"+name] = true
		}
	}
}
func (r *transactionReferences) addLink(p safeio.SymlinkProof) {
	for _, name := range []string{p.Path, p.Anchor, p.Temporary, p.PreviousTemporary, p.TargetRoot} {
		if name != "" {
			r.publications[p.Root+"/"+name] = true
		}
	}
}
func (r *transactionReferences) addLifecycle(root string, modes *lifecycleModes) {
	if modes == nil {
		return
	}
	// Generation is a namespace nonce, not an instruction to open or retain
	// an old creator transaction. Actual transaction IDs are protected above.
	for _, item := range modes.Skills {
		for _, name := range []string{item.Path, item.Backing} {
			if name != "" {
				r.publications[root+"/"+name] = true
			}
		}
	}
}
func (r *transactionReferences) addModeChanges(root string, changes []lifecycleModeChange) {
	for _, change := range changes {
		for _, name := range []string{change.Path, change.BeforeQuarantine, change.AfterQuarantine} {
			if name != "" {
				r.publications[root+"/"+name] = true
			}
		}
		if change.BeforeLink != nil {
			r.addLink(*change.BeforeLink)
		}
		if p := change.CreatedDirectory; p != nil {
			for _, name := range []string{p.Path, p.Temporary} {
				if name != "" {
					r.publications[root+"/"+name] = true
				}
			}
		}
	}
}
func (r *transactionReferences) addIntentObjects(i intent) {
	if i.MachineRestore != nil {
		r.addMachineRestore(i.Binding.UnitID, i.MachineRestore)
	}
	if i.CodexAdoption != nil {
		var old receipt
		if json.Unmarshal(i.CodexAdoption.Receipt, &old) == nil {
			r.addReceipt(old.Binding.UnitID, old)
		}
		for _, p := range i.CodexAdoption.Before {
			r.addPublication(p)
		}
		for _, p := range i.CodexAdoption.Links {
			r.addLink(p)
		}
	}
	if i.CodexProject != nil {
		for _, p := range codexIntentProjects(i.CodexProject) {
			if p.Before != nil {
				r.addPublication(*p.Before)
			}
		}
	}
	if i.Cursor != nil && i.Cursor.Before != nil {
		r.addPublication(*i.Cursor.Before)
	}
	if i.Claude != nil {
		for _, d := range i.Claude.Documents {
			if d.Before != nil {
				r.addPublication(*d.Before)
			}
		}
	}
	if i.Codex != nil && i.Codex.Document.Before != nil {
		r.addPublication(*i.Codex.Document.Before)
	}
	if i.ZCode != nil {
		for _, d := range i.ZCode.Documents {
			if d.Before != nil {
				r.addPublication(*d.Before)
			}
		}
	}
	if i.DSH != nil && i.DSH.Before != nil {
		r.addPublication(*i.DSH.Before)
	}
	r.addLifecycle(i.Binding.StoreSHA256, i.Lifecycle)
	r.addModeChanges(i.Binding.StoreSHA256, i.ModeChanges)
}

// This is the single liveness boundary for private journal collection. It
// never treats a mutable operation status or an aborted terminal as proof of
// completed rollback. The selected operation and all its Before/source inputs
// are retained even after their receipt decision becomes terminal.
func (s *selected) transactionReferences(ctx context.Context, previous *operation, current receipt, currentRaw []byte) (result *transactionReferences, returned error) {
	r := &transactionReferences{transactions: map[string]bool{}, publications: map[string]bool{}, inputs: map[string]*wire{}}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, r.close())
		}
	}()
	r.addReceipt(s.binding.UnitID, current)
	currentWire, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return nil, err
	}
	r.inputs[s.currentPath] = currentWire
	if string(currentWire.raw) != string(currentRaw) {
		return nil, ErrRecovery
	}
	if previous != nil {
		r.transactions[s.binding.UnitID+"/"+previous.ID] = true
		r.addReceipt(s.binding.UnitID, previous.Proposal)
		if len(previous.PreviousReceipt) > 0 {
			prior, err := s.decodeReceipt(previous.PreviousReceipt)
			if err != nil {
				return nil, err
			}
			r.addReceipt(s.binding.UnitID, prior)
		}
		w, err := readWire(ctx, s.home, s.operationPath)
		if err != nil {
			return nil, err
		}
		r.inputs[s.operationPath] = w
		if previous.wire == nil || string(w.raw) != string(previous.wire.raw) {
			return nil, ErrRecovery
		}
		for _, entry := range previous.Entries {
			for _, p := range []*safeio.PublicationProof{entry.Previous, entry.Current} {
				if p != nil {
					r.addPublication(*p)
				}
			}
			for _, p := range []*safeio.RemovalProof{entry.Removal, entry.Retirement} {
				if p != nil {
					for _, name := range []string{p.PrivatePath, p.PrivatePath + "/value", p.PrivatePath + "/receipt.json", p.PrivatePath + ".receipt.json"} {
						r.publications[previous.Binding.StoreSHA256+"/"+name] = true
					}
				}
			}
		}
		for _, entry := range previous.LinkEntries {
			if entry.Previous != nil {
				r.addLink(*entry.Previous)
			}
			if entry.Current != nil {
				r.addLink(*entry.Current)
			}
		}
		r.addModeChanges(previous.Binding.StoreSHA256, previous.ModeChanges)
	}
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir+"/transactions", maxTransactions)
	if err != nil {
		return nil, err
	}
	seenRevisions := map[uint64]bool{}
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			return nil, ErrConflict
		}
		name := s.intentPath(entry.Name())
		iw, err := readWire(ctx, s.home, name)
		if err != nil {
			return nil, err
		}
		r.inputs[name] = iw
		i, err := s.decodeIntent(iw.raw, entry.Name())
		if err != nil {
			return nil, err
		}
		tw, err := readWire(ctx, s.home, s.terminalPath(entry.Name()))
		if err != nil {
			return nil, err
		}
		r.inputs[s.terminalPath(entry.Name())] = tw
		item := retainedTransaction{id: entry.Name(), intent: i, intentWire: iw, terminalWire: tw}
		r.addIntentObjects(i)
		if !tw.present {
			r.transactions[s.binding.UnitID+"/"+item.id] = true
		} else {
			item.terminal, err = s.decodeTerminal(tw.raw, entry.Name(), i, digest(iw.raw))
			if err != nil {
				return nil, err
			}
			if item.terminal.Status == "committed" {
				if seenRevisions[item.terminal.Revision] {
					return nil, ErrConflict
				}
				seenRevisions[item.terminal.Revision] = true
				if item.terminal.Revision > r.floor.Revision {
					r.floor = item.terminal
				}
			}
		}
		r.records = append(r.records, item)
	}
	if r.floor.ID != "" {
		r.transactions[s.binding.UnitID+"/"+r.floor.ID] = true
	}
	if current.Revision != r.floor.Revision || current.Revision > 0 && (current.TransactionID != r.floor.ID || digest(currentRaw) != r.floor.ReceiptSHA256) {
		return nil, ErrRecovery
	}
	// Use the controller's actual source/shape contract. Shared documents may
	// legitimately have different byte hashes in two intents of one source.
	// A current-executable witness needs no old terminal; a historical source
	// keeps an already-live witness or one deterministic authenticated record.
	for _, pending := range r.records {
		if pending.terminalWire.present {
			continue
		}
		if err := s.protectPendingTransactionWitness(ctx, r, pending); err != nil {
			return nil, err
		}
	}
	if err := s.protectZcodeTransactionReferences(ctx, r); err != nil {
		return nil, err
	}
	return r, nil
}

func (s *selected) protectPendingTransactionWitness(ctx context.Context, r *transactionReferences, pending retainedTransaction) error {
	if pending.intent.Source == s.executionIdentity && s.controllerCurrentResourcesMatch(ctx, pending.intent) {
		return nil
	}
	var candidates []string
	for _, witness := range r.records {
		if !witness.terminalWire.present || witness.intent.Source != pending.intent.Source || !s.controllerHistoricalResourcesMatch(pending.intent, witness.intent) {
			continue
		}
		key := s.binding.UnitID + "/" + witness.id
		if r.transactions[key] {
			return nil
		}
		candidates = append(candidates, key)
	}
	if len(candidates) == 0 {
		return ErrConflict
	}
	sort.Strings(candidates)
	r.transactions[candidates[0]] = true
	return nil
}

func (s *selected) protectZcodeTransactionReferences(ctx context.Context, r *transactionReferences) error {
	probe := &selected{options: s.options, home: s.home, binding: s.binding, zcode: &zcodeInput{configPath: filepath.Join(s.options.Homes.UserHome, ".zcode/cli/config.json")}}
	// The transfer history belongs to the ZCode principal, regardless of
	// which installation unit is collecting its own transaction history.
	probe.options.Tool, probe.options.Scope = "zcode", "global"
	records, wires, err := probe.readZcodeTransfers(ctx)
	if err != nil {
		return err
	}
	// Keep the chain's actual carriers as well as its hashes. Absence and
	// present identities remain fenced until the collection request ends.
	for _, w := range wires {
		if w.path == "" {
			w.close()
			return ErrRecovery
		}
		if prior := r.inputs[w.path]; prior != nil {
			prior.close()
		}
		r.inputs[w.path] = w
	}
	for _, record := range records {
		var old receipt
		if strictjson.Decode(record.intent.OldReceipt, &old) != nil {
			return ErrConflict
		}
		r.addReceipt(record.intent.Old.Binding.UnitID, old)
		if record.commit != nil {
			r.transactions[record.intent.New.Binding.UnitID+"/"+record.commit.Transaction] = true
		}
	}
	return nil
}

func (s *selected) checkTransactionReferences(ctx context.Context, r *transactionReferences, skip map[string]bool) (returned error) {
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	for name, w := range r.inputs {
		if skip[name] {
			continue
		}
		if w.version != nil {
			if err := w.version.Check(ctx, s.home, name); err != nil {
				return err
			}
		} else if _, err := s.home.EntryKind(name); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrRecovery, err)
		}
	}
	// Re-read the immutable transfer closure rather than allowing an earlier
	// absence observation to hide a newly introduced cross-unit reference.
	latest := &transactionReferences{transactions: map[string]bool{}, publications: map[string]bool{}, inputs: map[string]*wire{}}
	defer func() { returned = errors.Join(returned, latest.close()) }()
	if err := s.protectZcodeTransactionReferences(ctx, latest); err != nil {
		return err
	}
	for key := range latest.transactions {
		if !r.transactions[key] {
			return ErrRecovery
		}
	}
	return nil
}

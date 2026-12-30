package installmachine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"reflect"
	"sync"
)

func runtimeNativeForHandoff(ctx context.Context, s *runtimeOwnerSelection, p safeio.WindowsHandoffPublication) error {
	var original *safeio.WindowsStoreTransactionPublication
	for _, e := range s.selected.events {
		if e.Phase == "runtime-native-issued" {
			if original != nil {
				return ErrRecovery
			}
			var issued runtimeNativeIssued
			if err := strictjson.DecodeBounded(e.Facts, &issued, MaxUpgradeResultBytes); err != nil {
				return err
			}
			copy := issued.Publication
			original = &copy
		}
	}
	if original == nil {
		return ErrRecovery
	}
	if _, err := runtimeNativeRecord(ctx, s, *original); err != nil {
		return err
	}
	n := *original
	if n.Home != p.Home || n.RootID != p.RootID || n.StateID != p.StateID || n.Operation != p.Operation || n.RecordSHA256 != p.RecordSHA256 || n.WorkerID != p.WorkerID || n.WorkerSHA256 != p.WorkerSHA256 {
		return ErrRecovery
	}
	return nil
}
func runtimeHandoffAuthority(ctx context.Context, op *runtimeCopyOperation) (context.Context, error) {
	raw := bytes.Clone(op.raw)
	return safeio.WithWindowsHandoffAuthority(ctx, safeio.WindowsHandoffAuthority{Reference: raw,
		Verify: func(ctx context.Context, ref json.RawMessage, p safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose) error {
			return VerifyWindowsRuntimeHandoff(ctx, op.home, ref, p, purpose)
		},
		Issue: func(ctx context.Context, p safeio.WindowsHandoffPublication) (returned error) {
			if p.OwnerSHA256 != digest(raw) {
				return ErrRecovery
			}
			if err := op.check(ctx); err != nil {
				return err
			}
			owner, err := selectRuntimeOwner(ctx, op.home, raw, p.Home, p.RootID, p.StateID, p.WorkerSHA256, true)
			if err != nil {
				return err
			}
			err = errors.Join(runtimeNativeForHandoff(ctx, owner, p), checkWindowsHandoffBudgetLedgerForFormat(owner.selected.events, p, safeio.WindowsHandoffIssueCheck, windowsRuntimeOwnerFormat), owner.check(ctx), owner.close())
			if err != nil {
				return err
			}
			if err := op.journal.append(ctx, "windows-handoff-issued", runtimeHandoffIssued{windowsRuntimeOwnerFormat, op.journal.id, p}); err != nil {
				return err
			}
			return op.check(ctx)
		}, Claim: func(ctx context.Context, p safeio.WindowsHandoffPublication, child safeio.WindowsHandoffProcess) error {
			if child.PID == 0 || child.Created == 0 {
				return ErrRecovery
			}
			if err := op.check(ctx); err != nil {
				return err
			}
			if err := VerifyWindowsRuntimeHandoff(ctx, op.home, raw, p, safeio.WindowsHandoffClaimCheck); err != nil {
				return err
			}
			if err := op.journal.append(ctx, "windows-handoff-child-granted", windowsHandoffChildGrant{windowsRuntimeOwnerFormat, p, child}); err != nil {
				return err
			}
			return op.check(ctx)
		}, Settle: func(ctx context.Context, ref json.RawMessage, p safeio.WindowsHandoffPublication, spent int64) error {
			return SettleWindowsRuntimeWait(ctx, op.home, ref, p, spent)
		}})
}
func VerifyWindowsRuntimeHandoff(ctx context.Context, home string, raw json.RawMessage, p safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose) (returned error) {
	if purpose != safeio.WindowsHandoffIssueCheck && purpose != safeio.WindowsHandoffClaimCheck && purpose != safeio.WindowsHandoffEnterCheck && purpose != safeio.WindowsHandoffRetireCheck {
		return ErrRecovery
	}
	if len(raw) == 0 || len(raw) > 32768 {
		return ErrRecovery
	}
	raw = bytes.Clone(raw)
	if p.OwnerSHA256 != digest(raw) || p.ParentPID == 0 || p.ParentCreated == 0 || p.File.ID == "" || !validHandoffBudget(p.Budget) {
		return ErrRecovery
	}
	owner, err := selectRuntimeOwner(ctx, home, raw, p.Home, p.RootID, p.StateID, p.WorkerSHA256, purpose != safeio.WindowsHandoffRetireCheck)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	if err := runtimeNativeForHandoff(ctx, owner, p); err != nil {
		return err
	}
	matched := 0
	for _, event := range owner.selected.events {
		if event.Phase == "runtime-handoff-child-granted" || event.Phase == "runtime-handoff-wait-settled" {
			return ErrRecovery
		}
		if event.Phase == "windows-handoff-issued" {
			var issued runtimeHandoffIssued
			if err := strictjson.DecodeBounded(event.Facts, &issued, MaxUpgradeResultBytes); err != nil {
				return err
			}
			if issued.Format != windowsRuntimeOwnerFormat || issued.Operation != owner.selected.journal.id {
				return ErrRecovery
			}
			if issued.Publication.File.ID != p.File.ID {
				continue
			}
			if issued.Publication != p {
				return ErrRecovery
			}
			if err := runtimePublicEvent(ctx, owner, event); err != nil {
				return err
			}
			matched++
		}
		if event.Phase == "windows-handoff-child-granted" || event.Phase == "windows-handoff-wait-settled" {
			if err := runtimePublicEvent(ctx, owner, event); err != nil {
				return err
			}
		}
	}
	if matched != 1 {
		return ErrRecovery
	}
	if err := checkWindowsHandoffBudgetLedgerForFormat(owner.selected.events, p, purpose, windowsRuntimeOwnerFormat); err != nil {
		return err
	}
	if purpose != safeio.WindowsHandoffIssueCheck {
		self, err := safeio.CurrentWindowsHandoffProcess()
		if err != nil {
			return err
		}
		grants := 0
		for _, event := range owner.selected.events {
			if event.Phase != "windows-handoff-child-granted" {
				continue
			}
			var grant windowsHandoffChildGrant
			if err := strictjson.DecodeBounded(event.Facts, &grant, MaxUpgradeResultBytes); err != nil {
				return err
			}
			if grant.Publication.Budget.Transfer != p.Budget.Transfer {
				continue
			}
			if grant.Format != windowsRuntimeOwnerFormat || grant.Publication != p || grant.Child.PID == 0 || grant.Child.Created == 0 {
				return ErrRecovery
			}
			if purpose == safeio.WindowsHandoffEnterCheck && grant.Child != self {
				return ErrRecovery
			}
			if purpose == safeio.WindowsHandoffRetireCheck && grant.Child != self {
				alive, err := safeio.WindowsHandoffProcessAlive(grant.Child)
				if err != nil || alive {
					return errors.Join(ErrRecovery, err)
				}
			}
			if err := runtimePublicEvent(ctx, owner, event); err != nil {
				return err
			}
			grants++
		}
		if purpose == safeio.WindowsHandoffEnterCheck && grants != 1 || purpose == safeio.WindowsHandoffClaimCheck && grants != 0 || grants > 1 {
			return ErrRecovery
		}
	}
	return owner.check(ctx)
}
func runtimeForeignCheck(ctx context.Context, lease *installcoord.Lease) error {
	if err := lease.CheckMaintenance(ctx); err != nil {
		return err
	}
	reserved, err := readUpgradeReservation(ctx, lease)
	if err != nil || reserved != nil {
		return errors.Join(ErrRecovery, err, reserved.close())
	}
	selected, err := selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	if err != nil || selected != nil {
		return errors.Join(ErrRecovery, err, selected.close())
	}
	return lease.Check(ctx)
}
func runtimeJournalUnderLease(ctx context.Context, lease *installcoord.Lease, raw json.RawMessage) (selected *restartJournal, returned error) {
	var ref windowsRuntimeOwnerRef
	if err := strictjson.DecodeBounded(raw, &ref, 32768); err != nil {
		return nil, err
	}
	if ref.Format != windowsRuntimeOwnerFormat || ref.Journal.Prefix != runtimePrefix(lease) {
		return nil, ErrRecovery
	}
	current, err := selectJournalForDomain(ctx, lease.ControlStore(), runtimePrefix(lease), lease.CheckControlPath, runtimeCopyDomain())
	if err != nil || current == nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	defer func() {
		if selected == nil {
			returned = errors.Join(returned, current.close())
		}
	}()
	actual, err := windowsOriginalJournalRef(current.journal)
	if err != nil || !reflect.DeepEqual(actual, ref.Journal) || current.terminalProposal != nil {
		return nil, errors.Join(ErrRecovery, err)
	}
	pending, err := lease.ControlStore().PendingFixedPublication(ctx, current.journal.slotName)
	if err != nil || pending {
		return nil, errors.Join(ErrRecovery, err)
	}
	for _, p := range current.publications {
		if err := lease.ControlStore().CheckPublication(ctx, p); err != nil {
			return nil, err
		}
	}
	return current, nil
}
func SettleWindowsRuntimeWait(ctx context.Context, home string, raw json.RawMessage, p safeio.WindowsHandoffPublication, spent int64) (returned error) {
	if len(raw) == 0 || len(raw) > 32768 || !validHandoffBudget(p.Budget) {
		return ErrRecovery
	}
	raw = bytes.Clone(raw)
	alive, err := safeio.WindowsHandoffProcessAlive(safeio.WindowsHandoffProcess{PID: p.ParentPID, Created: p.ParentCreated})
	if err != nil || alive {
		return errors.Join(ErrRecovery, err)
	}
	if spent < p.Budget.SpentNS || spent > p.Budget.LimitNS {
		return ErrRecovery
	}
	if err := VerifyWindowsRuntimeHandoff(ctx, home, raw, p, safeio.WindowsHandoffEnterCheck); err != nil {
		return err
	}
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	if err := runtimeForeignCheck(ctx, lease); err != nil {
		return err
	}
	selected, err := runtimeJournalUnderLease(ctx, lease, raw)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.close()) }()
	if err := VerifyWindowsRuntimeHandoff(ctx, home, raw, p, safeio.WindowsHandoffEnterCheck); err != nil {
		return err
	}
	self, err := safeio.CurrentWindowsHandoffProcess()
	if err != nil {
		return err
	}
	settlement := windowsHandoffWaitSettlement{windowsHandoffChildGrant{windowsRuntimeOwnerFormat, p, self}, spent}
	count := 0
	for _, event := range selected.events {
		if event.Phase != "windows-handoff-wait-settled" {
			continue
		}
		var old windowsHandoffWaitSettlement
		if err := strictjson.DecodeBounded(event.Facts, &old, MaxUpgradeResultBytes); err != nil {
			return err
		}
		if old.Grant.Publication.Budget.Transfer != p.Budget.Transfer {
			continue
		}
		if old != settlement {
			return ErrRecovery
		}
		count++
	}
	if count > 1 {
		return ErrRecovery
	}
	if count == 0 {
		if err := selected.journal.append(ctx, "windows-handoff-wait-settled", settlement); err != nil {
			return err
		}
	}
	return errors.Join(VerifyWindowsRuntimeHandoff(ctx, home, raw, p, safeio.WindowsHandoffEnterCheck), lease.Check(ctx), selected.journal.check(ctx))
}
func WindowsRuntimeActivationGate(ctx context.Context, home, manifest string, raw json.RawMessage, entered safeio.WindowsHandoffPublication) (check func() error, record func(context.Context, *safeio.WindowsStoreFinalProof) error, close func() error, returned error) {
	if len(raw) == 0 || len(raw) > 32768 {
		return nil, nil, nil, ErrRecovery
	}
	raw = bytes.Clone(raw)
	if err := VerifyWindowsRuntimeHandoff(ctx, home, raw, entered, safeio.WindowsHandoffEnterCheck); err != nil {
		return nil, nil, nil, err
	}
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return nil, nil, nil, err
	}
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err != nil {
		return nil, nil, nil, errors.Join(err, target.Close())
	}
	var selected *restartJournal
	var mu sync.RWMutex
	var closed bool
	var closeErr error
	held := false
	release := func() error {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return closeErr
		}
		closed = true
		closeErr = errors.Join(selected.close(), lease.Close(), target.Close())
		return closeErr
	}
	defer func() {
		if !held {
			returned = errors.Join(returned, release())
		}
	}()
	if err := runtimeForeignCheck(ctx, lease); err != nil {
		return nil, nil, nil, err
	}
	selected, err = runtimeJournalUnderLease(ctx, lease, raw)
	if err != nil {
		return nil, nil, nil, err
	}
	intent, ok := selected.domainIntent.(runtimeCopyIntent)
	if !ok || intent.Desired.Manifest != manifest {
		return nil, nil, nil, ErrRecovery
	}
	base := func(checkCtx context.Context) error {
		return errors.Join(lease.Check(checkCtx), selected.journal.check(checkCtx), VerifyWindowsRuntimeHandoff(checkCtx, home, raw, entered, safeio.WindowsHandoffEnterCheck))
	}
	check = func() error {
		mu.RLock()
		defer mu.RUnlock()
		if closed {
			return ErrRecovery
		}
		return base(ctx)
	}
	record = func(checkCtx context.Context, p *safeio.WindowsStoreFinalProof) error {
		mu.Lock()
		defer mu.Unlock()
		if closed {
			return ErrRecovery
		}
		return recordRuntimeFinal(checkCtx, home, raw, selected.journal, base, p)
	}
	if err := check(); err != nil {
		return nil, nil, nil, err
	}
	held = true
	return check, record, release, nil
}
func CompleteWindowsRuntimeCopy(ctx context.Context, home string, raw json.RawMessage, native nativeinstall.Result) (result nativeinstall.Result, returned error) {
	result = native
	if native.StoreOutcome != nil {
		value := *native.StoreOutcome
		result.StoreOutcome = &value
	}
	defer func() { retainRuntimeOutcome(&result, native, returned) }()
	if len(raw) == 0 || len(raw) > 32768 {
		return result, ErrRecovery
	}
	raw = bytes.Clone(raw)
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	if err := runtimeForeignCheck(ctx, lease); err != nil {
		return result, err
	}
	selected, err := runtimeJournalUnderLease(ctx, lease, raw)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, selected.close()) }()
	result, err = confirmRuntimeFinal(ctx, home, raw, selected, native)
	if err != nil {
		return result, err
	}
	intent, ok := selected.domainIntent.(runtimeCopyIntent)
	if !ok {
		return result, ErrRecovery
	}
	committed, durable, err := selected.journal.decide(ctx, "applied", func() error {
		return errors.Join(lease.Check(ctx), selected.journal.check(ctx), checkRuntimeApplied(ctx, home, intent.Desired))
	})
	if err != nil || !committed || !durable {
		return result, errors.Join(ErrRecovery, err)
	}
	return result, selected.journal.settle(ctx)
}

package installunit

import (
	"bytes"
	"context"
	"errors"
	"path"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// MachineRestartFailure preserves an authenticated historical producer commit
// when a later namespace/resource check refuses recovery. Its observations do
// not authorize restoration and never manufacture a fresh durability barrier.
type MachineRestartFailure struct {
	cause   error
	outcome MachineOutcome
}

func (e *MachineRestartFailure) Error() string                         { return e.cause.Error() }
func (e *MachineRestartFailure) Unwrap() error                         { return e.cause }
func (e *MachineRestartFailure) MachineRestartOutcome() MachineOutcome { return e.outcome }

// observeKnownTerminals is diagnostic only. It selects canonical private
// metadata in the actual runtime, not public target files or new mutation
// authority. Thus a damaged public output cannot erase a prior committed fact.
func (r *MachineRestart) observeKnownTerminals(ctx context.Context) {
	if r == nil || r.membership == nil || r.membership.check(ctx) != nil || !machineLifecycleScope(r.options) || r.before.Tool != r.options.Tool || r.before.Scope != r.options.Scope || r.before.TargetRoot != r.options.TargetRoot {
		return
	}
	unit := r.before.UnitID
	if unit == "" {
		if locator, err := r.selectLocator(ctx); err == nil && locator != nil {
			unit = locator.Binding.UnitID
		}
	}
	if unit == "" && r.selected != nil {
		unit = r.selected.binding.UnitID
	}
	if !hashPattern.MatchString(unit) {
		return
	}
	home, err := safeio.OpenInput(r.options.Homes.RuntimeHome)
	if err != nil {
		return
	}
	defer home.Close()
	homeMeta, err := home.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return
	}
	defer homeMeta.Close()
	homeFacts, err := homeMeta.Facts()
	if err != nil {
		return
	}
	unitDir := path.Join(stateDirectory, unit)
	for _, name := range []string{unitDir, unitDir + "/transactions"} {
		meta, err := home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if err != nil {
			return
		}
		facts, factErr := meta.Facts()
		checkErr := meta.CheckDirectory(ctx, home, name)
		closeErr := meta.Close()
		if factErr != nil || checkErr != nil || closeErr != nil || !privateFactsMatch(facts, "directory", 0700) {
			return
		}
	}
	entries, err := home.ReadDirBounded(ctx, unitDir+"/transactions", maxTransactions)
	if err != nil {
		return
	}
	type observed struct {
		i         intent
		t         terminal
		committed bool
	}
	records := []observed{}
	revisions := map[uint64]bool{}
	var floor uint64
	project := digest([]byte(r.options.Root))
	if r.options.Scope == "global" {
		project = ""
	}
	store, target, err := machineUnitStoreGeometry(ctx, r.options, r.before.TargetRoot)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			return
		}
		iw, err := readWire(ctx, home, path.Join(unitDir, "transactions", entry.Name(), "intent.json"))
		if err != nil {
			return
		}
		var i intent
		decodeErr := strictjson.Decode(iw.raw, &i)
		base := i.Binding
		base.UnitID = ""
		if decodeErr != nil || i.Format != operationFormat || i.ID != entry.Name() || i.Revision == 0 || !validSource(i.Source) || validateMachineMembership(i.MachineMembership) != nil || i.Binding.UnitID != unit || digest(encode(base)) != unit || i.Binding.HomeID != homeFacts.NativeID || i.Binding.HomeSHA256 != digest([]byte(r.options.Homes.RuntimeHome)) || i.Binding.StoreSHA256 != digest([]byte(store)) || i.Binding.Target != target || i.Binding.Tool != r.options.Tool || i.Binding.Scope != r.options.Scope || i.Binding.ProjectSHA256 != project || !nativeIDPattern.MatchString(i.Binding.StoreID) || !nativeIDPattern.MatchString(i.Binding.TargetID) || r.before.Present && i.Binding.TargetID != r.before.Namespace.TargetID {
			iw.close()
			return
		}
		tw, err := readWire(ctx, home, path.Join(unitDir, "transactions", entry.Name(), "terminal.json"))
		if err != nil {
			iw.close()
			return
		}
		item := observed{i: i}
		if tw.present {
			check := &selected{}
			item.t, err = check.decodeTerminal(tw.raw, i.ID, i, digest(iw.raw))
			if err != nil {
				iw.close()
				tw.close()
				return
			}
			item.committed = item.t.Status == "committed"
			if item.committed {
				if revisions[item.t.Revision] {
					iw.close()
					tw.close()
					return
				}
				revisions[item.t.Revision] = true
				if item.t.Revision > floor {
					floor = item.t.Revision
				}
			}
		}
		iw.close()
		tw.close()
		records = append(records, item)
	}
	var prior receipt
	if len(r.before.CurrentReceipt) > 0 {
		if strictjson.Decode(r.before.CurrentReceipt, &prior) != nil || prior.Binding.UnitID != unit {
			return
		}
	}
	resources, err := lifecycleResources(target, r.before.DesiredSource.Version)
	if err != nil {
		return
	}
	for _, record := range records {
		i := record.i
		if !record.committed || floor < i.Revision || !r.matchesMembership(i.MachineMembership) || i.MachineRestore != nil || i.Source != r.before.DesiredSource || i.PreviousReceiptSHA256 != optionalDigest(r.before.CurrentReceipt) || i.Revision != prior.Revision+1 || !sameResourceVersions(i.Resources, resources) || !allLifecycleCopies(i.Lifecycle) {
			continue
		}
		r.outcome.Changed, r.outcome.PriorCommitObserved = true, true
		r.outcome.Result.OperationCommitted = true
		r.outcome.Result.TransactionID = i.ID
		r.outcome.Result.Version = r.before.DesiredSource.Version
		r.outcome.Result.Status = "PARTIAL"
		r.outcome.Result.RecoveryRequired = true
		for _, restoration := range records {
			ci := restoration.i
			if !restoration.committed || floor < ci.Revision || !r.matchesMembership(ci.MachineMembership) || ci.MachineRestore == nil || !bytes.Equal(ci.MachineRestore.Before, r.before.CurrentReceipt) || ci.Revision != i.Revision+1 || ci.PreviousReceiptSHA256 != digest(ci.MachineRestore.IssuedAfter) {
				continue
			}
			var issued receipt
			if strictjson.Decode(ci.MachineRestore.IssuedAfter, &issued) != nil || issued.TransactionID != i.ID || issued.Binding != i.Binding || digest(ci.MachineRestore.IssuedAfter) != record.t.ReceiptSHA256 {
				continue
			}
			expected := []resource{}
			for _, v := range r.before.Resources {
				if v.Present && v.Proof != nil {
					expected = append(expected, resource{Path: v.Path, SHA256: v.SHA256, Mode: v.Mode})
				}
			}
			if !sameResourceVersions(ci.Resources, expected) {
				continue
			}
			r.outcome.CompensationCommitted = true
		}
		return
	}
}

func (r *MachineRestart) restartFailure(ctx context.Context, cause error) error {
	r.observeKnownTerminals(ctx)
	if !r.outcome.Result.OperationCommitted && !r.outcome.CompensationCommitted {
		return cause
	}
	out := r.outcome
	out.Result.RecoveryRequired = true
	out.Result.Error = cause.Error()
	return &MachineRestartFailure{cause: cause, outcome: out}
}

func closeRestartView(view *recoveryView) error {
	if view == nil {
		return nil
	}
	var result error
	for _, w := range []*wire{view.currentWire, view.terminalWire, view.intentWire, view.floorWire, view.floorIntentWire} {
		result = errors.Join(result, closeTransferWire(w))
	}
	view.currentWire, view.terminalWire, view.intentWire, view.floorWire, view.floorIntentWire = nil, nil, nil, nil, nil
	return result
}

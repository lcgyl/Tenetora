package installunit

import (
	"context"
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var ErrDSHMachineUpgradeScope = errors.New("another installed DSH profile or fallback shares this runtime and requires coordinated upgrade")

// DSHMachineTarget identifies one committed installation under the runtime.
type DSHMachineTarget struct {
	Root, UnitID string
	Loose        bool
}

type dshMachineReceipt struct {
	receipt
	locator string
}

// DSHMachineEnvironment selects the exact producer target from the plan.
func DSHMachineEnvironment(original map[string]string, root string, loose bool) map[string]string {
	env := make(map[string]string, len(original)+2)
	for key, value := range original {
		env[key] = value
	}
	env["DSH_PROFILE_DIR"] = root
	if loose {
		// The owned loose surface is independent of the selected native profile.
		env["DSH_HOME"] = filepath.Dir(root)
	}
	return env
}

// DSHMachineUpgradeTargets resolves only owned targets under the configured
// DSH home or at the explicitly selected profile. An old receipt cannot
// locate an unknown external parent from its path digest.
func DSHMachineUpgradeTargets(ctx context.Context, o Options) ([]DSHMachineTarget, error) {
	receipts, err := dshMachineReceipts(ctx, o.Homes.RuntimeHome)
	if err != nil || len(receipts) == 0 {
		return nil, err
	}
	var known []string
	for _, receipt := range receipts {
		if receipt.locator != "" {
			known = append(known, receipt.locator)
		}
	}
	if len(known) == len(receipts) {
		return matchDSHMachineTargets(ctx, receipts, known)
	}
	profiles, err := dshRetirementProfiles(ctx, o)
	if err != nil {
		return nil, err
	}
	home, err := installregistry.NormalizePath(selectedDSHHome(o), o.Homes.UserHome)
	if err != nil {
		return nil, err
	}
	looseRoot := filepath.Join(home, "skills")
	roots := append(append(profiles, looseRoot), known...)
	slices.Sort(roots)
	return matchDSHMachineTargets(ctx, receipts, slices.Compact(roots))
}

func CheckDSHMachineUpgradeTargets(ctx context.Context, runtimeHome string, roots []string) error {
	_, err := VerifyDSHMachineUpgradeTargets(ctx, runtimeHome, roots)
	return err
}

// VerifyDSHMachineUpgradeTargets re-observes coverage of an already selected set.
func VerifyDSHMachineUpgradeTargets(ctx context.Context, runtimeHome string, roots []string) ([]DSHMachineTarget, error) {
	receipts, err := dshMachineReceipts(ctx, runtimeHome)
	if err != nil {
		return nil, err
	}
	return matchDSHMachineTargets(ctx, receipts, roots)
}

func matchDSHMachineTargets(ctx context.Context, receipts []dshMachineReceipt, roots []string) ([]DSHMachineTarget, error) {
	var targets []DSHMachineTarget
	for _, r := range receipts {
		b := r.Binding
		found := false
		for _, root := range roots {
			parent := filepath.Dir(root)
			if filepath.Base(root) != b.Target || digest([]byte(parent)) != b.StoreSHA256 {
				continue
			}
			target, err := installcoord.Capture(ctx, root)
			if err != nil {
				return nil, err
			}
			facts, err := target.Facts()
			err = errors.Join(err, target.Check(ctx), target.Close())
			if err != nil {
				return nil, err
			}
			if !facts.Present || facts.Path != root || facts.TargetID != b.TargetID {
				return nil, ErrDSHMachineUpgradeScope
			}
			store, err := installcoord.Capture(ctx, parent)
			if err != nil {
				return nil, err
			}
			facts, err = store.Facts()
			err = errors.Join(err, store.Check(ctx), store.Close())
			if err != nil {
				return nil, err
			}
			if !facts.Present || facts.Path != parent || facts.TargetID != b.StoreID {
				return nil, ErrDSHMachineUpgradeScope
			}
			targets = append(targets, DSHMachineTarget{Root: root, UnitID: b.UnitID, Loose: r.DSH.Mode == "skills-only"})
			found = true
			break
		}
		if !found {
			return nil, ErrDSHMachineUpgradeScope
		}
	}
	slices.SortFunc(targets, func(a, b DSHMachineTarget) int { return strings.Compare(a.Root, b.Root) })
	return targets, nil
}

func dshMachineReceipts(ctx context.Context, runtimeHome string) (receipts []dshMachineReceipt, returned error) {
	home, err := safeio.OpenInput(runtimeHome)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, home.Close()) }()
	homeTarget, err := installcoord.Capture(ctx, runtimeHome)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, homeTarget.Close()) }()
	homeFacts, err := homeTarget.Facts()
	if err != nil || !homeFacts.Present {
		return nil, errors.Join(ErrConflict, err)
	}
	entries, err := home.ReadDirBounded(ctx, stateDirectory, maxTransactions*4)
	if recoveryInputMissing(err) {
		return nil, homeTarget.Check(ctx)
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) {
			continue
		}
		unit := path.Join(stateDirectory, entry.Name())
		w, err := readWire(ctx, home, path.Join(unit, "current.json"))
		if err != nil {
			return nil, err
		}
		if !w.present {
			w.close()
			if err := checkMissingDSHMachineReceipt(ctx, home, unit); err != nil {
				return nil, err
			}
			continue
		}
		var r receipt
		err = strictjson.Decode(w.raw, &r)
		if err != nil {
			w.close()
			return nil, err
		}
		if r.Binding.Tool != "dsh" || r.Binding.Scope != "global" {
			w.close()
			continue
		}
		err = errors.Join(verifyDSHMachineReceipt(ctx, home, homeFacts, entry.Name(), r, w.raw),
			checkDSHMachineCommitFloor(ctx, home, unit, &r), w.version.Check(ctx, home, w.path))
		w.close()
		if err != nil {
			return nil, err
		}
		if len(r.Resources) != 0 {
			locator, err := readDSHLocator(ctx, home, unit, r.Binding)
			if err != nil {
				return nil, err
			}
			receipts = append(receipts, dshMachineReceipt{receipt: r, locator: locator})
		}
	}
	return receipts, homeTarget.Check(ctx)
}

func checkMissingDSHMachineReceipt(ctx context.Context, home *safeio.Store, unit string) error {
	w, err := readWire(ctx, home, path.Join(unit, "operation.json"))
	if err != nil {
		return err
	}
	defer w.close()
	if w.present {
		var op operation
		if err = strictjson.Decode(w.raw, &op); err != nil {
			return err
		}
		// A first install which was rolled back never had a current receipt.
		if op.Binding.Tool == "dsh" && (op.Status != "rolled-back" || len(op.PreviousReceipt) != 0) {
			return ErrRecovery
		}
	}
	return checkDSHMachineCommitFloor(ctx, home, unit, nil)
}

func checkDSHMachineCommitFloor(ctx context.Context, home *safeio.Store, unit string, current *receipt) error {
	transactions := path.Join(unit, "transactions")
	entries, err := home.ReadDirBounded(ctx, transactions, maxTransactions)
	if recoveryInputMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			return ErrRecovery
		}
		w, err := readWire(ctx, home, path.Join(transactions, entry.Name(), "terminal.json"))
		if err != nil {
			return err
		}
		var decision terminal
		if w.present {
			err = strictjson.Decode(w.raw, &decision)
		}
		w.close()
		if err != nil {
			return err
		}
		if decision.Binding.Tool == "dsh" && decision.Status == "committed" &&
			(current == nil || decision.Binding != current.Binding || decision.Revision > current.Revision ||
				decision.Revision == current.Revision && decision.ID != current.TransactionID) {
			return ErrRecovery
		}
	}
	return nil
}

func verifyDSHMachineReceipt(ctx context.Context, home *safeio.Store, homeFacts installcoord.TargetFacts, unit string, r receipt, raw []byte) error {
	b := r.Binding
	b.UnitID = ""
	validShape := r.DSH != nil && (r.DSH.Mode == "native" || r.DSH.Mode == "skills-only")
	if len(r.Resources) == 0 {
		validShape = r.MachineRestore != nil && r.DSH == nil && len(r.Links) == 0
	}
	if r.Format != receiptFormat || r.Binding.UnitID != unit || digest(encode(b)) != unit ||
		b.HomeID != homeFacts.TargetID || b.HomeSHA256 != digest([]byte(homeFacts.Path)) ||
		b.ProjectSHA256 != "" || !nativeIDPattern.MatchString(b.StoreID) || !nativeIDPattern.MatchString(b.TargetID) ||
		!hashPattern.MatchString(b.StoreSHA256) || safeio.ValidateComponent(b.Target) != nil ||
		r.Revision == 0 || !idPattern.MatchString(r.TransactionID) || !validSource(r.Source) ||
		!validShape {
		return ErrRecovery
	}
	s := &selected{home: home, unitDir: path.Join(stateDirectory, unit)}
	iw, err := readWire(ctx, home, s.intentPath(r.TransactionID))
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	defer iw.close()
	var i intent
	if !iw.present || strictjson.Decode(iw.raw, &i) != nil || i.Format != operationFormat ||
		i.ID != r.TransactionID || i.Revision != r.Revision || i.Binding != r.Binding ||
		r.MachineRestore == nil && (i.Source != r.Source || i.DSH == nil || i.DSH.Spec != *r.DSH) ||
		r.MachineRestore != nil && (i.MachineRestore == nil || digest(encode(i.MachineRestore)) != digest(encode(r.MachineRestore))) {
		return ErrRecovery
	}
	tw, err := readWire(ctx, home, s.terminalPath(r.TransactionID))
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	defer tw.close()
	t, err := s.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
	if err != nil || !tw.present || t.Status != "committed" || t.ReceiptSHA256 != digest(raw) {
		return ErrRecovery
	}
	return nil
}

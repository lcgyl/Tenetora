package installunit

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func canonicalZcodeRelative(name string) bool {
	if name == "" || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (s *selected) lockZcodeTransferTargets(ctx context.Context) error {
	old := s.zcode.transfer.old
	if old.binding.TargetID == s.binding.TargetID {
		if old.options.TargetRoot != s.options.TargetRoot {
			return ErrConflict
		}
		var err error
		s.unlockTarget, err = s.target.LockExisting(ctx, path.Join(s.binding.Target, ".tenetora-install.lock"))
		return err
	}
	values := []*selected{old, s}
	sort.Slice(values, func(a, b int) bool { return values[a].options.TargetRoot < values[b].options.TargetRoot })
	var unlocks []func() error
	for _, value := range values {
		var unlock func() error
		var err error
		name := path.Join(value.binding.Target, ".tenetora-install.lock")
		if value == old {
			unlock, err = value.target.LockExisting(ctx, name)
		} else {
			unlock, err = value.target.Lock(ctx, name)
		}
		if err != nil {
			for n := len(unlocks) - 1; n >= 0; n-- {
				_ = unlocks[n]()
			}
			return err
		}
		unlocks = append(unlocks, unlock)
	}
	s.unlockTarget = func() error {
		var err error
		for n := len(unlocks) - 1; n >= 0; n-- {
			err = errors.Join(err, unlocks[n]())
		}
		return err
	}
	return nil
}

// The absolute locator is only a routing hint from the immutable old intent.
// zcodeOldCandidate reconstructs its original exact policy and authenticates
// the store/root IDs, entire controller and committed receipt before writes.
func (s *selected) oldZcodeStore(ctx context.Context, r receipt) (string, error) {
	if r.ZCode == nil || !hashPattern.MatchString(r.Binding.UnitID) || !idPattern.MatchString(r.TransactionID) || strings.HasPrefix(r.ZCode.CacheRoot, "/") || path.Clean(r.ZCode.CacheRoot) != r.ZCode.CacheRoot {
		return "", ErrConflict
	}
	for _, part := range strings.Split(r.ZCode.CacheRoot, "/") {
		if part == "" || part == "." || part == ".." {
			return "", ErrConflict
		}
	}
	w, err := readWire(ctx, s.home, stateDirectory+"/"+r.Binding.UnitID+"/transactions/"+r.TransactionID+"/intent.json")
	if err != nil {
		return "", err
	}
	defer w.close()
	var i intent
	if !w.present || strictjson.Decode(w.raw, &i) != nil || i.Binding != r.Binding || i.ID != r.TransactionID || i.ZCode == nil || i.ZCode.Spec != *r.ZCode {
		return "", ErrConflict
	}
	var absolute string
	for _, d := range i.ZCode.Documents {
		if d.Kind == "registry" {
			var p struct {
				Data map[string]map[string]json.RawMessage `json:"data"`
			}
			if json.Unmarshal(d.ManagedJSON, &p) != nil || json.Unmarshal(p.Data["user"]["installPath"], &absolute) != nil {
				return "", ErrConflict
			}
		}
	}
	if !filepath.IsAbs(absolute) {
		return "", ErrConflict
	}
	canonical, err := installregistry.NormalizePath(absolute, "")
	if err != nil || canonical != absolute {
		return "", ErrConflict
	}
	store := absolute
	for range strings.Split(r.ZCode.CacheRoot, "/") {
		store = filepath.Dir(store)
	}
	if filepath.Join(store, filepath.FromSlash(r.ZCode.CacheRoot)) != absolute {
		return "", ErrConflict
	}
	return store, nil
}

func (s *selected) baselineZcodeReceipt(ctx context.Context, skipUnit string, preserveProfiles bool) (binding, []byte, error) {
	entries, err := s.home.ReadDirBounded(ctx, stateDirectory, maxTransactions*4)
	if errors.Is(err, fs.ErrNotExist) {
		return binding{}, nil, nil
	}
	if err != nil {
		return binding{}, nil, err
	}
	var found binding
	var raw []byte
	for _, entry := range entries {
		if !entry.IsDir() || !hashPattern.MatchString(entry.Name()) || entry.Name() == skipUnit {
			continue
		}
		w, err := readWire(ctx, s.home, stateDirectory+"/"+entry.Name()+"/current.json")
		if err != nil {
			return binding{}, nil, err
		}
		var r receipt
		currentValid := w.present && strictjson.Decode(w.raw, &r) == nil
		scope, err := s.baselineZcodeCurrentScope(ctx, entry.Name(), w.present, currentValid, r)
		if err != nil {
			w.close()
			return binding{}, nil, err
		}
		if scope != "zcode/global" {
			w.close()
			continue
		}
		if raw != nil {
			if !preserveProfiles {
				w.close()
				return binding{}, nil, ErrConflict
			}
			if found.UnitID < r.Binding.UnitID {
				w.close()
				continue
			}
		}
		found, raw = r.Binding, append([]byte(nil), w.raw...)
		w.close()
	}
	return found, raw, nil
}

// Coarse classification only refuses observed damaged/contradictory state.
// A structurally classified binding is not authenticated ownership: an actual
// ZCode source still passes the original immutable-controller/root selection.
// Current fields cannot impersonate another tool to hide a ZCode operation.
func (s *selected) baselineZcodeCurrentScope(ctx context.Context, unit string, present, decoded bool, current receipt) (string, error) {
	currentScope := ""
	if decoded && current.Format == receiptFormat && current.Revision > 0 && idPattern.MatchString(current.TransactionID) && validSource(current.Source) && len(current.Resources) > 0 && len(current.Resources) <= 128 {
		currentScope = s.baselineUnitScope(unit, current.Binding)
	}
	w, err := readWire(ctx, s.home, stateDirectory+"/"+unit+"/operation.json")
	if err != nil {
		return "", err
	}
	defer w.close()
	operationScope := ""
	var record operation
	if w.present {
		if strictjson.Decode(w.raw, &record) != nil || record.Format != operationFormat || record.Revision == 0 || !idPattern.MatchString(record.ID) || !validSource(record.Source) || !hashPattern.MatchString(record.IntentSHA256) {
			return "", ErrConflict
		}
		operationScope = s.baselineUnitScope(unit, record.Binding)
		if operationScope == "" {
			return "", ErrConflict
		}
	}
	if currentScope != "" && operationScope != "" && current.Binding != record.Binding {
		return "", ErrConflict
	}
	if currentScope == "zcode/global" {
		return currentScope, nil
	}
	if operationScope == "zcode/global" {
		return "", ErrRecovery
	}
	if currentScope != "" {
		return currentScope, nil
	}
	// A genuine supported other-tool operation can classify its own damaged
	// current pointer. It neither supplies nor suppresses an owned ZCode row.
	if operationScope != "" {
		return operationScope, nil
	}
	if !present && !w.present {
		return "", nil
	} // empty, pre-journal container
	return "", ErrConflict
}

func (s *selected) baselineUnitScope(unit string, b binding) string {
	if !hashPattern.MatchString(unit) || b.UnitID != unit || b.HomeID != s.binding.HomeID || b.HomeSHA256 != s.binding.HomeSHA256 || !nativeIDPattern.MatchString(b.HomeID) || !hashPattern.MatchString(b.HomeSHA256) || !hashPattern.MatchString(b.StoreSHA256) || !nativeIDPattern.MatchString(b.StoreID) || !nativeIDPattern.MatchString(b.TargetID) || !canonicalZcodeRelative(b.Target) || !supportedUnitScope(b.Tool, b.Scope) {
		return ""
	}
	if b.Scope == "global" && b.ProjectSHA256 != "" || b.Scope == "project" && !hashPattern.MatchString(b.ProjectSHA256) {
		return ""
	}
	expected := b
	expected.UnitID = ""
	if digest(encode(expected)) != unit {
		return ""
	}
	return b.Tool + "/" + b.Scope
}

// An explicit update may prepare a new SDK storage container only after the
// prior global unit has been authenticated. Read-only plans never call this
// preparation; they continue reporting the selected target's real absence.
func (s *selected) zcodeCanPrepareMissingTarget(ctx context.Context) (bool, error) {
	if s.zcode == nil || ctx.Value(zcodeCandidateKey{}) != nil {
		return false, nil
	}
	home, err := safeio.Open(s.options.Homes.RuntimeHome)
	if err != nil {
		return false, err
	}
	defer home.Close()
	meta, err := home.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return false, err
	}
	facts, err := meta.Facts()
	_ = meta.Close()
	if err != nil {
		return false, err
	}
	probe := &selected{options: s.options, home: home, zcode: s.zcode, binding: binding{HomeSHA256: digest([]byte(s.options.Homes.RuntimeHome)), HomeID: facts.NativeID}}
	records, wires, err := probe.readZcodeTransfers(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		for _, w := range wires {
			w.close()
		}
	}()
	var b binding
	var raw []byte
	if len(records) > 0 {
		head := records[len(records)-1]
		if !head.settled {
			if filepath.Join(head.intent.New.Store, filepath.FromSlash(head.intent.New.Binding.Target)) != s.options.TargetRoot || head.intent.New.Cache != s.zcode.cacheBase {
				return false, ErrRecovery
			}
			b, raw = head.intent.Old.Binding, head.intent.OldReceipt
		} else {
			b = head.intent.New.Binding
			if filepath.Join(head.intent.New.Store, filepath.FromSlash(b.Target)) == s.options.TargetRoot {
				return false, ErrConflict
			}
			w, err := readWire(ctx, home, stateDirectory+"/"+b.UnitID+"/current.json")
			if err != nil {
				return false, err
			}
			raw = append([]byte(nil), w.raw...)
			w.close()
		}
	} else {
		b, raw, err = probe.baselineZcodeReceipt(ctx, "", machineZcodeProfileRoute(s.options))
		if err != nil {
			return false, err
		}
		if raw == nil {
			return false, nil
		}
	}
	old, _, controller, _, err := probe.zcodeOldCandidate(ctx, b, raw)
	if err != nil {
		return false, err
	}
	defer old.close()
	defer controller.close()
	if old.options.TargetRoot == s.options.TargetRoot {
		return false, ErrConflict
	}
	return true, nil
}

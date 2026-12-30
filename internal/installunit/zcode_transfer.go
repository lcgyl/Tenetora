package installunit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

const zcodeTransferFormat = "tenetora-go-zcode-cache-transfer-v1"

var errZcodeRetirementPending = errors.New("authenticated old resource retirement is not settled")

// A transfer is deliberately separate from either unit's immutable decision.
// Neither an editable phase nor matching registry bytes can rebind a proof.
type zcodeTransferTuple struct {
	Binding binding `json:"binding"`
	Store   string  `json:"store"`
	Cache   string  `json:"cache"`
}
type zcodeTransferIntent struct {
	Format         string             `json:"format"`
	ID             string             `json:"id"`
	Revision       uint64             `json:"revision"`
	Previous       string             `json:"previous,omitempty"`
	Old            zcodeTransferTuple `json:"old"`
	New            zcodeTransferTuple `json:"new"`
	OldReceipt     []byte             `json:"old_receipt"`
	OldIntentSHA   string             `json:"old_intent_sha256"`
	OldTerminalSHA string             `json:"old_terminal_sha256"`
	Source         sourceIdentity     `json:"source"`
}
type zcodeTransferCommit struct {
	Format      string `json:"format"`
	IntentSHA   string `json:"intent_sha256"`
	Transaction string `json:"transaction"`
	ReceiptSHA  string `json:"receipt_sha256"`
	IntentHash  string `json:"unit_intent_sha256"`
	TerminalSHA string `json:"terminal_sha256"`
}
type zcodeTransferProgress struct {
	Format    string                         `json:"format"`
	IntentSHA string                         `json:"intent_sha256"`
	Removals  map[string]safeio.RemovalProof `json:"removals"`
}
type zcodeTransferSettled struct {
	Format      string `json:"format"`
	CommitSHA   string `json:"commit_sha256"`
	ProgressSHA string `json:"progress_sha256"`
}
type zcodeTransferRecord struct {
	intent  zcodeTransferIntent
	raw     []byte
	commit  *zcodeTransferCommit
	settled bool
}
type zcodeTransfer struct {
	principal      string
	record         zcodeTransferRecord
	old            *selected
	oldReceipt     receipt
	oldProjection  map[string][]byte
	oldController  *controllerSelection
	wires          []*wire
	progress       *wire
	unlock         func() error
	prepared       bool
	persisted      bool
	issued         []zcodeIssuedWire
	registryInputs []*zcodeRegistryAnchor
	prefixLease    *zcodePrincipalLease
}

// This private selector is read-only and must still reconstruct every root,
// source and exact cache contract. It is not a write/lock bypass.
type zcodeCandidate struct{ Binding binding }
type zcodeCandidateKey struct{}

func (t *zcodeTransfer) close() {
	if t == nil {
		return
	}
	if t.unlock != nil {
		_ = t.unlock()
	}
	if t.progress != nil {
		t.progress.close()
	}
	for _, w := range t.wires {
		w.close()
	}
	for _, w := range t.issued {
		w.wire.close()
	}
	for _, input := range t.registryInputs {
		_ = input.close()
	}
	if t.oldController != nil {
		t.oldController.close()
	}
	if t.old != nil {
		t.old.close()
	}
}

func (s *selected) zcodePrincipal() string {
	return "state/go-v1/zcode-cache-transfers/" + digest(encode(struct{ Home, HomeID, User string }{s.binding.HomeSHA256, s.binding.HomeID, s.options.Homes.UserHome}))
}
func transferGeneration(i zcodeTransferIntent) string {
	b := i.New.Binding
	b.UnitID = ""
	return digest(encode(struct {
		Binding                    binding
		Cache, OldUnit, OldReceipt string
	}{b, i.New.Cache, i.Old.Binding.UnitID, digest(i.OldReceipt)}))
}
func transferID(i zcodeTransferIntent) string {
	return digest(encode(struct {
		New, Old string
		Revision uint64
		Previous string
	}{i.New.Binding.UnitID, i.Old.Binding.UnitID, i.Revision, i.Previous}))[:32]
}
func (s *selected) setUnitBinding(b binding) {
	s.binding = b
	s.unitDir = stateDirectory + "/" + b.UnitID
	s.currentPath = s.unitDir + "/current.json"
	s.operationPath = s.unitDir + "/operation.json"
}
func transferStore(storage string, b binding) (string, error) {
	if b.Target == "" || path.Clean(b.Target) != b.Target || strings.HasPrefix(b.Target, "/") {
		return "", ErrConflict
	}
	store := storage
	for _, part := range strings.Split(b.Target, "/") {
		if part == "" || part == "." || part == ".." {
			return "", ErrConflict
		}
		store = filepath.Dir(store)
	}
	if filepath.Join(store, filepath.FromSlash(b.Target)) != storage {
		return "", ErrConflict
	}
	return store, nil
}
func transferCache(store string, r receipt) (string, error) {
	if r.ZCode == nil {
		return "", ErrConflict
	}
	parts := strings.Split(r.ZCode.CacheRoot, "/")
	if len(parts) < 3 || strings.Join(parts[len(parts)-3:len(parts)-1], "/") != "tenetora-local/tenetora" || parts[len(parts)-1] != r.Source.Version {
		return "", ErrConflict
	}
	base := filepath.Join(store, filepath.FromSlash(strings.Join(parts[:len(parts)-3], "/")))
	b := r.Binding
	b.UnitID = ""
	if r.Binding.UnitID != digest(encode(b)) {
		if filepath.Base(base) != r.Binding.UnitID || filepath.Base(filepath.Dir(base)) != ".tenetora-generations" {
			return "", ErrConflict
		}
		base = filepath.Dir(filepath.Dir(base))
	}
	return base, nil
}

func (s *selected) readZcodeTransfers(ctx context.Context) ([]zcodeTransferRecord, []*wire, error) {
	principal := s.zcodePrincipal()
	entries, err := s.home.ReadDirBounded(ctx, principal, maxTransactions+3)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var records []zcodeTransferRecord
	var wires []*wire
	fail := func(err error) ([]zcodeTransferRecord, []*wire, error) {
		for _, w := range wires {
			w.close()
		}
		return nil, nil, err
	}
	checkpoints, err := s.readPrefixCheckpoints(ctx)
	if err != nil {
		return fail(err)
	}
	var prefix *zcodePrefixCheckpoint
	for n := range checkpoints {
		wires = append(wires, checkpoints[n].inputs...)
	}
	for n := range checkpoints {
		if !checkpoints[n].pending {
			prefix = &checkpoints[n].value
		}
	}
	for _, entry := range entries {
		if entry.Name() == ".lock" {
			continue
		}
		if entry.Name() == ".checkpoints" || entry.Name() == ".maintenance" {
			if !entry.IsDir() {
				return fail(ErrConflict)
			}
			continue
		}
		if !entry.IsDir() || !idPattern.MatchString(entry.Name()) {
			return fail(ErrConflict)
		}
		if drop, covered := checkpointDrop(prefix, entry.Name()); covered {
			if err := s.checkCoveredTransfer(ctx, drop); err != nil {
				return fail(err)
			}
			continue
		}
		base := principal + "/" + entry.Name()
		w, err := readWire(ctx, s.home, base+"/intent.json")
		if err != nil {
			return fail(err)
		}
		wires = append(wires, w)
		if !w.present {
			children, err := s.home.ReadDirBounded(ctx, base, 1)
			if err != nil {
				return fail(err)
			}
			if len(children) == 0 {
				meta, err := s.home.SelectMetadata(ctx, base, safeio.MetadataPrivateOwned)
				if err != nil {
					return fail(err)
				}
				facts, err := meta.Facts()
				_ = meta.Close()
				if err != nil || !privateFactsMatch(facts, "directory", 0700) {
					return fail(ErrConflict)
				}
				continue // no transfer decision or target authority existed yet
			}
		}
		var i zcodeTransferIntent
		if !w.present || strictjson.Decode(w.raw, &i) != nil || i.Format != zcodeTransferFormat || i.ID != entry.Name() || i.ID != transferID(i) || i.New.Binding.UnitID != transferGeneration(i) || i.Revision == 0 || !validSource(i.Source) || !hashPattern.MatchString(i.OldIntentSHA) || !hashPattern.MatchString(i.OldTerminalSHA) {
			return fail(ErrConflict)
		}
		for _, tuple := range []zcodeTransferTuple{i.Old, i.New} {
			if tuple.Binding.Tool != "zcode" || tuple.Binding.Scope != "global" || tuple.Binding.HomeSHA256 != s.binding.HomeSHA256 || tuple.Binding.HomeID != s.binding.HomeID || !nativeIDPattern.MatchString(tuple.Binding.TargetID) || !filepath.IsAbs(tuple.Cache) || !filepath.IsAbs(tuple.Store) || filepath.Clean(tuple.Cache) != tuple.Cache || filepath.Clean(tuple.Store) != tuple.Store || !canonicalZcodeRelative(tuple.Binding.Target) {
				return fail(ErrConflict)
			}
		}
		r := zcodeTransferRecord{intent: i, raw: bytes.Clone(w.raw)}
		cw, err := readWire(ctx, s.home, base+"/commit.json")
		if err != nil {
			return fail(err)
		}
		wires = append(wires, cw)
		if cw.present {
			var c zcodeTransferCommit
			if strictjson.Decode(cw.raw, &c) != nil || c.Format != zcodeTransferFormat || c.IntentSHA != digest(w.raw) || !idPattern.MatchString(c.Transaction) || !hashPattern.MatchString(c.ReceiptSHA) || !hashPattern.MatchString(c.IntentHash) || !hashPattern.MatchString(c.TerminalSHA) {
				return fail(ErrConflict)
			}
			r.commit = &c
		}
		sw, err := readWire(ctx, s.home, base+"/settled.json")
		if errors.Is(err, safeio.ErrFixedPending) {
			records = append(records, r)
			continue
		}
		if err != nil {
			return fail(err)
		}
		wires = append(wires, sw)
		if sw.present {
			var settled zcodeTransferSettled
			if r.commit == nil || strictjson.Decode(sw.raw, &settled) != nil || settled.Format != zcodeTransferFormat || settled.CommitSHA != digest(cw.raw) || !hashPattern.MatchString(settled.ProgressSHA) {
				return fail(ErrConflict)
			}
			pw, err := readWire(ctx, s.home, base+"/progress.json")
			if err != nil {
				return fail(err)
			}
			wires = append(wires, pw)
			if !pw.present {
				return fail(ErrRecovery)
			}
			validationErr := s.validateZcodeSettledRetirements(ctx, r, pw.raw)
			if validationErr != nil && !errors.Is(validationErr, errZcodeRetirementPending) {
				return fail(validationErr)
			}
			r.settled = validationErr == nil && digest(pw.raw) == settled.ProgressSHA
		}
		records = append(records, r)
	}
	if len(records) > maxTransactions {
		return fail(ErrConflict)
	}
	sort.Slice(records, func(a, b int) bool { return records[a].intent.Revision < records[b].intent.Revision })
	var offset uint64
	if prefix != nil {
		offset = prefix.Through
	}
	for n, r := range records {
		if r.intent.Revision != offset+uint64(n+1) {
			return fail(ErrConflict)
		}
		if n == 0 {
			if prefix == nil && r.intent.Previous != "" || prefix != nil && r.intent.Previous != prefix.LastIntentSHA {
				return fail(ErrConflict)
			}
		} else if !records[n-1].settled || r.intent.Previous != digest(records[n-1].raw) || r.intent.Old.Binding != records[n-1].intent.New.Binding || r.intent.Old.Cache != records[n-1].intent.New.Cache {
			return fail(ErrConflict)
		}
	}
	if err := s.checkpointWitness(prefix, records); err != nil {
		return fail(err)
	}
	return records, wires, nil
}

func (s *selected) zcodeOldCandidate(ctx context.Context, b binding, raw []byte) (*selected, receipt, *controllerSelection, map[string][]byte, error) {
	var r receipt
	if strictjson.Decode(raw, &r) != nil || r.Binding != b {
		return nil, r, nil, nil, ErrConflict
	}
	store, err := s.oldZcodeStore(ctx, r)
	if err != nil {
		return nil, r, nil, nil, err
	}
	cache, err := transferCache(store, r)
	if err != nil {
		return nil, r, nil, nil, err
	}
	o := s.options
	o.TargetRoot = filepath.Join(store, filepath.FromSlash(b.Target))
	o.Environment = map[string]string{}
	for k, v := range s.options.Environment {
		o.Environment[k] = v
	}
	o.Environment["ZCODE_PLUGIN_HOME"] = cache
	o.Environment["ZCODE_STORAGE_DIR"], o.Environment["ZCODE_HOME"] = o.TargetRoot, o.TargetRoot
	old, err := selectUnitPhaseMode(context.WithValue(ctx, zcodeCandidateKey{}, &zcodeCandidate{b}), o, true, false)
	if err != nil {
		return nil, r, nil, nil, err
	}
	fail := func(err error) (*selected, receipt, *controllerSelection, map[string][]byte, error) {
		old.close()
		return nil, r, nil, nil, err
	}
	if old.target.Path() != store || old.zcode.cacheBase != cache {
		return fail(ErrConflict)
	}
	r, err = old.decodeReceipt(raw)
	if err != nil {
		return fail(err)
	}
	c, err := old.selectController(ctx)
	if err != nil {
		return fail(err)
	}
	i, err := old.zcodeIntentForReceipt(ctx, r)
	if err != nil {
		c.close()
		return fail(err)
	}
	floor, err := old.floor(ctx)
	if err != nil || floor.ID != r.TransactionID || floor.ReceiptSHA256 != digest(raw) || floor.Revision != r.Revision {
		c.close()
		return fail(ErrConflict)
	}
	projections := map[string][]byte{}
	for _, d := range i.Documents {
		projections[d.Kind] = bytes.Clone(d.ManagedJSON)
	}
	return old, r, c, projections, nil
}

func (s *selected) discoverZcodeTransfer(ctx context.Context, readonly bool) error {
	if s.zcode == nil || ctx.Value(zcodeCandidateKey{}) != nil {
		return nil
	}
	records, wires, err := s.readZcodeTransfers(ctx)
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			for _, w := range wires {
				w.close()
			}
		}
	}()
	var oldBinding binding
	var oldRaw []byte
	var pending *zcodeTransferRecord
	_, machine := ctx.Value(machineSelectionKey{}).(machineSelectionKey)
	preserveProfile := machine && machineZcodeProfileRoute(s.options)
	if len(records) > 0 {
		latest := records[len(records)-1]
		if !latest.settled {
			if latest.intent.New.Cache != s.zcode.cacheBase || filepath.Join(latest.intent.New.Store, filepath.FromSlash(latest.intent.New.Binding.Target)) != s.options.TargetRoot {
				return fmt.Errorf("ZCode cache transfer is pending for the selected new cache; old configuration preserved: %w", ErrRecovery)
			}
			pending = &latest
			oldBinding, oldRaw = latest.intent.Old.Binding, latest.intent.OldReceipt
		} else {
			if err := s.validateLiveOldRegistry(ctx, latest); err != nil {
				return err
			}
			active := latest.intent.New
			if active.Cache == s.zcode.cacheBase && filepath.Join(active.Store, filepath.FromSlash(active.Binding.Target)) == s.options.TargetRoot {
				b := s.binding
				b.UnitID = active.Binding.UnitID
				if b != active.Binding {
					return ErrConflict
				}
				s.setUnitBinding(b)
				s.zcode.generation = b.UnitID
				// The committed generation's current floor is verified by the
				// ordinary unit controller before any installation mutation.
				return s.validateZcodeTransferCommit(ctx, latest)
			}
			oldBinding = active.Binding
			w, err := readWire(ctx, s.home, stateDirectory+"/"+oldBinding.UnitID+"/current.json")
			if err != nil {
				return err
			}
			wires = append(wires, w)
			oldRaw = bytes.Clone(w.raw)
		}
	} else {
		selected, err := s.selectedZcodeRecoveryNamespace(ctx)
		if err != nil {
			return err
		}
		if selected {
			if preserveProfile {
				current, err := readWire(ctx, s.home, s.currentPath)
				if err != nil {
					return err
				}
				defer current.close()
				if current.present {
					restored, err := s.decodeReceipt(current.raw)
					if err != nil {
						return err
					}
					if emptyRestoredLifecycle(restored) {
						oldBinding, oldRaw, err = s.baselineZcodeReceipt(ctx, s.binding.UnitID, true)
						if err != nil {
							return err
						}
					}
				}
			}
			if oldRaw == nil {
				return nil
			}
		}
		if oldRaw == nil {
			w, err := readWire(ctx, s.home, s.currentPath)
			if err != nil {
				return err
			}
			wires = append(wires, w)
			if !w.present {
				oldBinding, oldRaw, err = s.baselineZcodeReceipt(ctx, "", preserveProfile)
				if err != nil {
					return err
				}
				if oldRaw == nil {
					return nil
				}
			} else {
				var r receipt
				if strictjson.Decode(w.raw, &r) != nil || r.Binding != s.binding {
					return ErrConflict
				}
				cache, err := transferCache(s.target.Path(), r)
				if err != nil {
					return err
				}
				if cache == s.zcode.cacheBase {
					return nil
				}
				oldBinding, oldRaw = r.Binding, bytes.Clone(w.raw)
			}
		}
	}
	old, r, c, projections, err := s.zcodeOldCandidate(ctx, oldBinding, oldRaw)
	if err != nil {
		return err
	}
	if preserveProfile && pending == nil && old.options.TargetRoot != s.options.TargetRoot {
		if err := old.verifyReceipt(ctx, r); err != nil {
			c.close()
			old.close()
			return err
		}
		s.zcode.profilePeer = &zcodeTransfer{old: old, oldReceipt: r, oldController: c, oldProjection: projections, wires: wires}
		keep = true
		return nil
	}
	if machine && pending == nil && len(records) == 0 &&
		old.binding == s.binding && old.target.Path() == s.target.Path() &&
		old.zcode.configPath == s.zcode.configPath && old.options.TargetRoot == s.options.TargetRoot {
		// A cache switch inside an unchanged controller and registry can
		// use the machine's ordinary file compensation. The old cache is
		// outside the new selected package and is preserved.
		c.close()
		old.close()
		return nil
	}
	t := &zcodeTransfer{principal: s.zcodePrincipal(), old: old, oldReceipt: r, oldProjection: projections, oldController: c, wires: wires}
	if pending != nil {
		t.record = *pending
		t.persisted = true
		iw, err := readWire(ctx, s.home, old.intentPath(r.TransactionID))
		if err != nil {
			t.close()
			return err
		}
		tw, err := readWire(ctx, s.home, old.terminalPath(r.TransactionID))
		if err != nil {
			iw.close()
			t.close()
			return err
		}
		t.wires = append(t.wires, iw, tw)
		if digest(iw.raw) != t.record.intent.OldIntentSHA || digest(tw.raw) != t.record.intent.OldTerminalSHA {
			t.close()
			return ErrRecovery
		}
	} else {
		i := zcodeTransferIntent{Format: zcodeTransferFormat, Revision: lastTransferRevision(records) + 1, Old: zcodeTransferTuple{old.binding, old.target.Path(), old.zcode.cacheBase}, New: zcodeTransferTuple{s.binding, s.target.Path(), s.zcode.cacheBase}, OldReceipt: oldRaw, Source: s.executionIdentity}
		if len(records) > 0 {
			i.Previous = digest(records[len(records)-1].raw)
		}
		iw, err := readWire(ctx, s.home, old.intentPath(r.TransactionID))
		if err != nil {
			t.close()
			return err
		}
		tw, err := readWire(ctx, s.home, old.terminalPath(r.TransactionID))
		if err != nil {
			iw.close()
			t.close()
			return err
		}
		t.wires = append(t.wires, iw, tw)
		i.OldIntentSHA, i.OldTerminalSHA = digest(iw.raw), digest(tw.raw)
		i.New.Binding.UnitID = transferGeneration(i)
		i.ID = transferID(i)
		t.record = zcodeTransferRecord{intent: i, raw: encode(i)}
	}
	if t.record.intent.New.Store != s.target.Path() {
		t.close()
		return ErrConflict
	}
	b := s.binding
	b.UnitID = t.record.intent.New.Binding.UnitID
	if b != t.record.intent.New.Binding {
		t.close()
		return ErrConflict
	}
	s.zcode.transfer = t
	s.setUnitBinding(b)
	s.zcode.generation = b.UnitID
	keep = true
	return nil
}

func (s *selected) validateZcodeTransferCommit(ctx context.Context, r zcodeTransferRecord) error {
	if r.commit == nil {
		return ErrRecovery
	}
	c := r.commit
	iw, err := readWire(ctx, s.home, s.intentPath(c.Transaction))
	if err != nil {
		return err
	}
	defer iw.close()
	tw, err := readWire(ctx, s.home, s.terminalPath(c.Transaction))
	if err != nil {
		return err
	}
	defer tw.close()
	i, err := s.decodeIntent(iw.raw, c.Transaction)
	if err != nil || digest(iw.raw) != c.IntentHash || i.Source != r.intent.Source || i.Binding != r.intent.New.Binding ||
		i.ZCode == nil || !s.validZcodeSpec(&i.ZCode.Spec, i.Source) {
		return ErrRecovery
	}
	terminal, err := s.decodeTerminal(tw.raw, c.Transaction, i, digest(iw.raw))
	if err != nil || digest(tw.raw) != c.TerminalSHA || terminal.Status != "committed" || terminal.ReceiptSHA256 != c.ReceiptSHA {
		return ErrRecovery
	}
	return nil
}

func (s *selected) transferPeer(kind string, managed []byte) bool {
	if s.zcode == nil {
		return false
	}
	peer := s.zcode.transfer
	if peer == nil {
		peer = s.zcode.profilePeer
	}
	if peer == nil || s.zcode.profilePeer != nil && kind != "config" {
		return false
	}
	old := peer.old
	if s.zcodeActualPath(s.zcodeDocumentNames()[kind]) != old.zcodeActualPath(old.zcodeDocumentNames()[kind]) {
		return false
	}
	return bytes.Equal(peer.oldProjection[kind], managed)
}

// Recheck the principal after acquiring the real target lock. A selector
// observed before another transfer's commit must not replay its old unit.
func (s *selected) validateZcodeTransferRoute(ctx context.Context) error {
	if s.zcode == nil {
		return nil
	}
	records, wires, err := s.readZcodeTransfers(ctx)
	if err != nil {
		return err
	}
	defer func() {
		for _, w := range wires {
			w.close()
		}
	}()
	if s.zcode.transfer == nil {
		if len(records) == 0 {
			return nil
		}
		head := records[len(records)-1]
		if !head.settled || head.intent.New.Binding != s.binding || head.intent.New.Cache != s.zcode.cacheBase {
			return ErrRecovery
		}
		return s.validateZcodeTransferCommit(ctx, head)
	}
	i := s.zcode.transfer.record.intent
	if len(records) > 0 && records[len(records)-1].intent.ID == i.ID {
		if !bytes.Equal(records[len(records)-1].raw, s.zcode.transfer.record.raw) {
			return ErrRecovery
		}
		return nil
	}
	if lastTransferRevision(records)+1 != i.Revision || len(records) > 0 && (!records[len(records)-1].settled || digest(records[len(records)-1].raw) != i.Previous) {
		return ErrRecovery
	}
	return nil
}

func (s *selected) prepareZcodeTransfer(ctx context.Context) error {
	if s.zcode == nil || s.zcode.transfer == nil {
		return nil
	}
	t := s.zcode.transfer
	if t.record.intent.Source != s.executionIdentity {
		return ErrRecovery
	}
	if err := t.oldController.check(ctx, t.old); err != nil {
		return err
	}
	prior, err := readWire(ctx, s.home, t.old.currentPath)
	if err != nil {
		return err
	}
	defer prior.close()
	if !bytes.Equal(prior.raw, t.record.intent.OldReceipt) {
		return ErrRecovery
	}
	floor, err := s.floor(ctx)
	if err != nil {
		return err
	}
	if floor.Revision == 0 {
		for _, proof := range t.oldReceipt.Resources {
			if !t.old.zcodeDocument(proof.Path) {
				if err := t.old.target.CheckPublication(ctx, proof); err != nil {
					return err
				}
			}
		}
		if _, opErr := s.home.EntryKind(s.operationPath); errors.Is(opErr, fs.ErrNotExist) {
			for kind, name := range t.old.zcodeDocumentNames() {
				raw, input, err := t.old.target.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
				if err != nil {
					return err
				}
				projection, _, splitErr := zcodeintegration.SplitMetadata(kind, raw)
				checkErr := input.Check(ctx, t.old.target, name)
				_ = input.Close()
				if splitErr != nil || checkErr != nil || !bytes.Equal(projection, t.oldProjection[kind]) {
					return errors.Join(ErrConflict, splitErr, checkErr)
				}
				if kind == "config" {
					enabled, err := zcodeintegration.MasterEnabled(raw)
					if err != nil || !enabled {
						return errors.Join(ErrConflict, err)
					}
				} else {
					count, onlyUser, err := zcodeintegration.RegistryIdentityCount(raw)
					if err != nil || count != 1 || !onlyUser {
						return errors.Join(ErrConflict, err)
					}
				}
			}
		} else if opErr != nil && !errors.Is(opErr, safeio.ErrFixedPending) {
			return opErr
		}
	}
	records, wires, err := s.readZcodeTransfers(ctx)
	if err != nil {
		return err
	}
	defer func() {
		for _, w := range wires {
			w.close()
		}
	}()
	if len(records) > 0 && records[len(records)-1].intent.ID == t.record.intent.ID {
		if !bytes.Equal(records[len(records)-1].raw, t.record.raw) {
			return ErrConflict
		}
	} else if lastTransferRevision(records)+1 != t.record.intent.Revision || len(records) > 0 && (!records[len(records)-1].settled || digest(records[len(records)-1].raw) != t.record.intent.Previous) {
		return ErrConflict
	}
	if err := s.home.EnsureDirectory(ctx, t.principal+"/"+t.record.intent.ID); err != nil {
		return err
	}
	t.unlock, err = s.home.Lock(ctx, t.principal+"/.lock")
	if err != nil {
		return err
	}
	t.prefixLease = &zcodePrincipalLease{t.principal, t.unlock}
	if err := s.maintainZcodePrefixLocked(ctx, t.prefixLease); err != nil {
		return err
	}
	name := t.principal + "/" + t.record.intent.ID + "/intent.json"
	w, err := readWire(ctx, s.home, name)
	if err != nil {
		return err
	}
	defer w.close()
	if w.present {
		if !bytes.Equal(w.raw, t.record.raw) {
			return ErrConflict
		}
	} else if err := s.home.PublishModeContext(ctx, name, t.record.raw, 0600); err != nil {
		return err
	}
	t.prepared = true
	t.persisted = true
	return checkpoint(ctx, s.options, "zcode-transfer-prepared")
}

func (s *selected) lockZcodeTransferUnits(ctx context.Context) error {
	t := s.zcode.transfer
	if err := s.home.EnsureDirectory(ctx, s.unitDir+"/transactions"); err != nil {
		return err
	}
	ids := []string{t.old.binding.UnitID, s.binding.UnitID}
	sort.Strings(ids)
	var unlocks []func() error
	for _, id := range ids {
		var unlock func() error
		var err error
		if id == t.old.binding.UnitID {
			unlock, err = s.home.LockExisting(ctx, stateDirectory+"/"+id+"/.lock")
		} else {
			unlock, err = s.home.Lock(ctx, stateDirectory+"/"+id+"/.lock")
		}
		if err != nil {
			for n := len(unlocks) - 1; n >= 0; n-- {
				_ = unlocks[n]()
			}
			return err
		}
		unlocks = append(unlocks, unlock)
	}
	s.unlockHome = func() error {
		var result error
		for n := len(unlocks) - 1; n >= 0; n-- {
			result = errors.Join(result, unlocks[n]())
		}
		return result
	}
	return nil
}

func (s *selected) finishZcodeTransfer(ctx context.Context, result Result, cause error) (Result, error) {
	if s.zcode == nil || s.zcode.transfer == nil {
		return result, cause
	}
	t := s.zcode.transfer
	if !t.prepared {
		return result, cause
	}
	fail := func(err error) (Result, error) {
		result = s.observeZcodeTransferCommit(result)
		return zcodeTransferRequired(result, errors.Join(cause, err))
	}
	floor, err := s.floor(ctx)
	if err != nil {
		return fail(err)
	}
	if floor.Revision == 0 {
		return fail(ErrRecovery)
	} // before commit ordinary unit rollback owns compensation
	raw, werr := readWire(ctx, s.home, s.currentPath)
	if werr != nil {
		return fail(werr)
	}
	t.wires = append(t.wires, raw)
	r, err := s.decodeReceipt(raw.raw)
	if err != nil || floor.ID != r.TransactionID || floor.ReceiptSHA256 != digest(raw.raw) || r.Source != t.record.intent.Source {
		return fail(ErrRecovery)
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return fail(err)
	}
	t.wires = append(t.wires, iw)
	tw, err := readWire(ctx, s.home, s.terminalPath(r.TransactionID))
	if err != nil {
		return fail(err)
	}
	t.wires = append(t.wires, tw)
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil {
		return fail(err)
	}
	decision, err := s.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
	if err != nil || decision.Status != "committed" || decision.ReceiptSHA256 != digest(raw.raw) {
		return fail(ErrRecovery)
	}
	result.OperationCommitted = true
	if err := s.verifyReceipt(ctx, r); err != nil {
		return fail(err)
	}
	if err := checkpoint(ctx, s.options, "zcode-transfer-new-committed"); err != nil {
		return fail(err)
	}
	commit := zcodeTransferCommit{zcodeTransferFormat, digest(t.record.raw), r.TransactionID, digest(raw.raw), digest(iw.raw), digest(tw.raw)}
	verifiedRecord := t.record
	verifiedRecord.commit = &commit
	base := t.principal + "/" + t.record.intent.ID
	commitRaw := encode(commit)
	commitWire, err := readWire(ctx, s.home, base+"/commit.json")
	if err != nil {
		return fail(err)
	}
	t.wires = append(t.wires, commitWire)
	if commitWire.present {
		if !bytes.Equal(commitWire.raw, commitRaw) {
			return fail(ErrRecovery)
		}
	} else if err := s.home.PublishModeContext(ctx, base+"/commit.json", commitRaw, 0600); err != nil {
		return fail(err)
	}
	if err := checkpoint(ctx, s.options, "zcode-transfer-committed"); err != nil {
		return fail(err)
	}
	guard := func() error {
		if err := s.checkRoots(ctx, true); err != nil {
			return err
		}
		if err := t.old.checkRoots(ctx, false); err != nil {
			return err
		}
		for _, held := range t.registryInputs {
			if err := held.check(ctx); err != nil {
				return err
			}
		}
		if err := s.checkZcodeSDK(ctx); err != nil {
			return err
		}
		if err := raw.version.Check(ctx, s.home, s.currentPath); err != nil {
			return err
		}
		if err := iw.version.Check(ctx, s.home, s.intentPath(r.TransactionID)); err != nil {
			return err
		}
		if err := tw.version.Check(ctx, s.home, s.terminalPath(r.TransactionID)); err != nil {
			return err
		}
		return s.verifyZcodeProjection(ctx, r)
	}
	if err := s.retireOldZcodeRegistry(ctx, base, commitRaw, guard); err != nil {
		return fail(err)
	}
	baseGuard := guard
	guard = func() error {
		if err := baseGuard(); err != nil {
			return err
		}
		if s.changesZcodeStorage() {
			return oldRegistryEmpty(ctx, t.old)
		}
		return nil
	}
	// Only the authenticated transfer and new immutable committed floor make
	// this exact progress controller eligible for ordinary fixed recovery.
	if _, err := s.home.RecoverFixed(ctx, base+"/progress.json"); err != nil {
		return fail(err)
	}
	progressWire, err := readWire(ctx, s.home, base+"/progress.json")
	if err != nil {
		return fail(err)
	}
	t.progress = progressWire
	progress := zcodeTransferProgress{zcodeTransferFormat, digest(t.record.raw), map[string]safeio.RemovalProof{}}
	if progressWire.present {
		if strictjson.Decode(progressWire.raw, &progress) != nil || progress.Format != zcodeTransferFormat || progress.IntentSHA != digest(t.record.raw) || progress.Removals == nil {
			return fail(ErrRecovery)
		}
	}
	proofs := map[string]safeio.PublicationProof{}
	for _, p := range t.oldReceipt.Resources {
		if !t.old.zcodeDocument(p.Path) {
			proofs[p.Path] = p
		}
	}
	if len(proofs) != 20 {
		return fail(ErrRecovery)
	}
	for name, p := range progress.Removals {
		original, ok := proofs[name]
		if !ok || safeio.ValidateRemovalProof(p) != nil || p.Original != name || p.SHA256 != original.SHA || p.MaxBytes != maxFileBytes || path.Dir(p.PrivatePath) != path.Dir(name) {
			return fail(ErrRecovery)
		}
	}
	for _, p := range t.oldReceipt.Resources {
		if t.old.zcodeDocument(p.Path) {
			continue
		}
		if err := guard(); err != nil {
			return fail(err)
		}
		issued, err := s.issuedRemovals(ctx, base, t.record, commitRaw, p, true)
		if err != nil {
			return fail(err)
		}
		if cursor, ok := progress.Removals[p.Path]; ok {
			if actual, exists := issued[issuedRemovalKey(cursor)]; !exists || actual != cursor {
				return fail(ErrRecovery)
			}
		}
		for _, removal := range issued {
			captured := path.Join(removal.PrivatePath, "value")
			if _, err := t.old.target.EntryKind(captured); err == nil {
				if err := t.old.target.CheckPublicationFile(ctx, p, captured); err != nil {
					return fail(err)
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				return fail(err)
			}
			captureGuard := func() error {
				if err := guard(); err != nil {
					return err
				}
				return t.old.target.CheckPublicationFile(ctx, p, captured)
			}
			if err := t.old.target.RecoverRemovalProof(ctx, removal, captureGuard); err != nil {
				return fail(err)
			}
		}
		_, publicErr := t.old.target.EntryKind(p.Path)
		recorded := len(issued) > 0
		if publicErr == nil || !recorded {
			if err := t.old.target.CheckPublication(ctx, p); err != nil {
				return fail(err)
			}
			if err := checkpoint(ctx, s.options, "zcode-transfer-before-retire:"+p.Path); err != nil {
				return fail(err)
			}
			if err := t.old.target.RemovePublishedWithProof(ctx, p, maxFileBytes, func(removal safeio.RemovalProof) error {
				if err := s.issueRemoval(ctx, base, commitRaw, p, removal); err != nil {
					return err
				}
				progress.Removals[p.Path] = removal
				return saveTransferWire(ctx, s.home, base+"/progress.json", &t.progress, encode(progress))
			}); err != nil {
				return fail(err)
			}
			if err := checkpoint(ctx, s.options, "zcode-transfer-after-retire:"+p.Path); err != nil {
				return fail(err)
			}
		} else if !errors.Is(publicErr, fs.ErrNotExist) {
			return fail(publicErr)
		}
		// Keep the original owned anchors as bounded recovery backups. They
		// allow an original inode reoccupation to be retired without adopting
		// an unrelated equal-content file or following an unknown alias.
	}
	settlementGuard := func() error {
		if err := guard(); err != nil {
			return err
		}
		if t.progress == nil || t.progress.version == nil {
			return ErrRecovery
		}
		if err := t.progress.version.Check(ctx, s.home, base+"/progress.json"); err != nil {
			return err
		}
		if err := s.checkIssuedRemovals(ctx); err != nil {
			return err
		}
		return s.validateZcodeSettledRetirements(ctx, verifiedRecord, t.progress.raw)
	}
	if err := settlementGuard(); err != nil {
		return fail(err)
	}
	if err := checkpoint(ctx, s.options, "zcode-transfer-before-settled"); err != nil {
		return fail(err)
	}
	if err := settlementGuard(); err != nil {
		return fail(err)
	}
	settledRaw := encode(zcodeTransferSettled{zcodeTransferFormat, digest(commitRaw), digest(t.progress.raw)})
	if _, err := s.home.RecoverFixed(ctx, base+"/settled.json"); err != nil {
		return fail(err)
	}
	settledWire, err := readWire(ctx, s.home, base+"/settled.json")
	if err != nil {
		return fail(err)
	}
	defer func() { t.wires = append(t.wires, settledWire) }()
	if settledWire.present {
		var prior zcodeTransferSettled
		if strictjson.Decode(settledWire.raw, &prior) != nil || prior.Format != zcodeTransferFormat || prior.CommitSHA != digest(commitRaw) || !hashPattern.MatchString(prior.ProgressSHA) {
			return fail(ErrRecovery)
		}
	}
	if !settledWire.present || !bytes.Equal(settledWire.raw, settledRaw) {
		if err := saveTransferWire(ctx, s.home, base+"/settled.json", &settledWire, settledRaw); err != nil {
			return fail(err)
		}
	}
	if err := checkpoint(ctx, s.options, "zcode-transfer-after-settled"); err != nil {
		return fail(err)
	}
	if err := settlementGuard(); err != nil {
		return fail(err)
	}
	if settledWire == nil || settledWire.version == nil {
		return fail(ErrRecovery)
	}
	if err := settledWire.version.Check(ctx, s.home, base+"/settled.json"); err != nil {
		return fail(err)
	}
	if cause != nil || !result.Durable {
		return fail(errors.Join(cause, ErrRecovery))
	}
	result.RecoveryRequired = false
	result.Installed, result.Updated = 0, 9
	return result, nil
}

// A settled marker is not evidence by itself. Bind the complete saved proof
// set and reject an original owned inode that still occupies an old name.
// Deleted cache directories and independently recreated user data remain
// ordinary absence/foreign data; neither grants cleanup authority here.
func (s *selected) validateZcodeSettledRetirements(ctx context.Context, record zcodeTransferRecord, raw []byte) error {
	if err := s.validateOldRegistryCertificate(ctx, record); err != nil {
		return err
	}
	i := record.intent
	var oldReceipt receipt
	if strictjson.Decode(i.OldReceipt, &oldReceipt) != nil || oldReceipt.Binding != i.Old.Binding || oldReceipt.Format != receiptFormat || !validSource(oldReceipt.Source) {
		return ErrRecovery
	}
	store, err := safeio.Open(i.Old.Store)
	if err != nil {
		return err
	}
	defer store.Close()
	meta, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return err
	}
	facts, err := meta.Facts()
	_ = meta.Close()
	if err != nil || store.Fingerprint() != i.Old.Binding.StoreSHA256 || facts.NativeID != i.Old.Binding.StoreID {
		return ErrRecovery
	}
	old := &selected{target: store, binding: i.Old.Binding, options: s.options, zcode: &zcodeInput{cacheBase: i.Old.Cache, configPath: s.zcode.configPath}}
	old.options.TargetRoot = filepath.Join(i.Old.Store, filepath.FromSlash(i.Old.Binding.Target))
	b := i.Old.Binding
	b.UnitID = ""
	if i.Old.Binding.UnitID != digest(encode(b)) {
		old.zcode.generation = i.Old.Binding.UnitID
	}
	var headers []resource
	for _, p := range oldReceipt.Resources {
		headers = append(headers, resource{Path: p.Path, SHA256: p.SHA, Mode: p.Mode})
		if !old.validProof(p, p.Path) {
			return ErrRecovery
		}
	}
	if !old.zcodeResourceSet(headers, oldReceipt.Source, oldReceipt.ZCode) {
		return ErrRecovery
	}
	var progress zcodeTransferProgress
	if strictjson.Decode(raw, &progress) != nil || progress.Format != zcodeTransferFormat || progress.IntentSHA != digest(record.raw) || len(progress.Removals) != 20 {
		return ErrRecovery
	}
	for _, p := range oldReceipt.Resources {
		if old.zcodeDocument(p.Path) {
			continue
		}
		removal, ok := progress.Removals[p.Path]
		if !ok || safeio.ValidateRemovalProof(removal) != nil || removal.Original != p.Path || removal.SHA256 != p.SHA || removal.MaxBytes != maxFileBytes || path.Dir(removal.PrivatePath) != path.Dir(p.Path) {
			return ErrRecovery
		}
		if record.commit == nil {
			return ErrRecovery
		}
		base := s.zcodePrincipal() + "/" + record.intent.ID
		issued, err := s.issuedRemovals(ctx, base, record, encode(*record.commit), p, false)
		if err != nil {
			return err
		}
		if actual, exists := issued[issuedRemovalKey(removal)]; !exists || actual != removal {
			return ErrRecovery
		}
		for _, capture := range issued {
			for _, name := range []string{capture.PrivatePath, capture.PrivatePath + ".receipt.json"} {
				if _, err := store.EntryKind(name); err == nil {
					return errZcodeRetirementPending
				} else if !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			}
		}
		observed, err := store.SelectMetadata(ctx, p.Path, safeio.MetadataObserve)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		observedFacts, err := observed.Facts()
		_ = observed.Close()
		if err != nil {
			return err
		}
		if observedFacts.NativeID == p.FileID {
			return errZcodeRetirementPending
		}
	}
	return nil
}

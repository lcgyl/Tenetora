package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const zcodeCompactionFormat = "tenetora-go-zcode-private-compaction-v1"
const zcodeCompactionLimit = 4 * 1024 * 1024

type zcodePrefixMaintenance struct {
	Format        string           `json:"format"`
	Principal     string           `json:"principal"`
	CheckpointSHA string           `json:"checkpoint_sha256"`
	Source        string           `json:"source"`
	Retired       string           `json:"retired"`
	Tree          zcodePrivateTree `json:"tree"`
}
type zcodePrincipalLease struct {
	principal string
	release   func() error
}

func (s *selected) compactionControl() string {
	return s.zcodePrincipal() + "/.maintenance/current.json"
}
func (s *selected) readCompactionControl(ctx context.Context) (*wire, error) {
	name := s.compactionControl()
	raw, input, err := s.home.SelectInput(ctx, name, zcodeCompactionLimit, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return &wire{path: name}, nil
	}
	if err != nil {
		return nil, err
	}
	confirmed, err := s.home.ReadInput(ctx, name, zcodeCompactionLimit, input)
	if err != nil || !bytes.Equal(raw, confirmed) {
		_ = input.Close()
		return nil, errors.Join(ErrRecovery, err)
	}
	return &wire{path: name, raw: raw, present: true, version: input}, nil
}
func (s *selected) saveCompaction(ctx context.Context, w **wire, record zcodePrefixMaintenance) error {
	raw := encode(record)
	if len(raw) > zcodeCompactionLimit {
		return ErrConflict
	}
	if *w == nil {
		var err error
		*w, err = s.readCompactionControl(ctx)
		if err != nil {
			return err
		}
	}
	prior := *w
	var err error
	if prior.present {
		if err := prior.version.Check(ctx, s.home, s.compactionControl()); err != nil {
			return err
		}
		err = s.home.ReplaceInput(ctx, s.compactionControl(), digest(prior.raw), 0600, prior.version, raw, 0600, zcodeCompactionLimit)
	} else {
		err = s.home.PublishModeContext(ctx, s.compactionControl(), raw, 0600)
	}
	if err != nil {
		return err
	}
	closeErr := closeTransferWire(prior)
	*w = nil
	next, readErr := s.readCompactionControl(ctx)
	if readErr != nil {
		return errors.Join(closeErr, readErr)
	}
	*w = next
	return errors.Join(closeErr, s.home.ConfirmFileDurable(ctx, s.compactionControl(), digest(raw), zcodeCompactionLimit))
}

func (s *selected) privateCompactionInventory(ctx context.Context, r zcodePrefixMaintenance) error {
	files := map[string]bool{}
	directories := map[string]string{".": r.Tree.RootID}
	for _, d := range r.Tree.Directories {
		directories[d.Path] = d.NativeID
	}
	for _, f := range r.Tree.Files {
		files[f.Path] = true
		if p := f.Publication; p != nil {
			files[strings.TrimPrefix(p.Anchor, r.Retired+"/")] = true
			files[strings.TrimPrefix(p.Temporary, r.Retired+"/")] = true
		}
		if p := f.Removal; p != nil {
			rel := strings.TrimPrefix(p.PrivatePath, r.Retired+"/")
			directories[rel] = p.DirectoryID
			files[rel+"/receipt.json"] = true
			files[rel+"/value"] = true
			files[rel+".receipt.json"] = true
		}
	}
	count := 0
	var walk func(string) error
	walk = func(relative string) error {
		count++
		if count > zcodePrivateTreeLimit*3 {
			return ErrRecovery
		}
		name := r.Retired
		if relative != "." {
			name = path.Join(name, relative)
		}
		meta, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if err != nil {
			return err
		}
		facts, err := meta.Facts()
		closeErr := meta.Close()
		if err != nil || closeErr != nil || facts.NativeID != directories[relative] || !privateFactsMatch(facts, "directory", 0700) {
			return errors.Join(ErrRecovery, err, closeErr)
		}
		entries, err := s.home.ReadDirBounded(ctx, name, zcodePrivateTreeLimit)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			rel := entry.Name()
			if relative != "." {
				rel = path.Join(relative, rel)
			}
			if entry.IsDir() {
				if _, ok := directories[rel]; !ok {
					return errUnprovenRetirement
				}
				if err := walk(rel); err != nil {
					return err
				}
			} else if !files[rel] {
				return errUnprovenRetirement
			}
		}
		return nil
	}
	return walk(".")
}

func (s *selected) validCompactionSubject(r zcodePrefixMaintenance, checkpoint zcodeCheckpointInput, checkpoints []zcodeCheckpointInput) bool {
	if r.Format != zcodeCompactionFormat || r.Principal != s.zcodePrincipal() || r.CheckpointSHA != digest(checkpoint.raw) || !nativeIDPattern.MatchString(r.Tree.RootID) || len(r.Tree.Files) == 0 || len(r.Tree.Files)+len(r.Tree.Directories) > zcodePrivateTreeLimit {
		return false
	}
	if r.Retired != path.Join(r.Principal, ".maintenance/retired", path.Base(r.Source)) {
		return false
	}
	if drop, ok := checkpointDrop(&checkpoint.value, path.Base(r.Source)); ok && r.Source == transferRootPath(r.Principal, drop.ID) {
		return r.Tree.RootID == drop.DirectoryID && checkpointCanonicalTreeHash(r.Tree.Files, r.Tree.Directories) == drop.TreeSHA
	}
	for _, old := range checkpoint.value.ObsoleteCheckpoints {
		if r.Source == path.Join(r.Principal, ".checkpoints", old.Name) {
			return r.Tree.RootID == old.DirectoryID && checkpointCanonicalTreeHash(r.Tree.Files, r.Tree.Directories) == old.TreeSHA
		}
	}
	return false
}

func (s *selected) resumeCompactionTree(ctx context.Context, r *zcodePrefixMaintenance, w **wire, guard func() error) (returned error) {
	if err := guard(); err != nil {
		return err
	}
	_, sourceErr := s.home.EntryKind(r.Source)
	_, retiredErr := s.home.EntryKind(r.Retired)
	if sourceErr == nil {
		if !errors.Is(retiredErr, fs.ErrNotExist) {
			return errors.Join(ErrRecovery, retiredErr)
		}
		if err := s.verifyPrivateTree(ctx, r.Source, r.Tree); err != nil {
			return err
		}
		selected, err := s.home.OpenDirectory(r.Source)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		id, err := safeio.DirectoryIdentity(selected)
		if err != nil || id != r.Tree.RootID {
			return errors.Join(ErrRecovery, err)
		}
		if err := checkpoint(ctx, s.options, "zcode-prefix-before-isolate"); err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := s.home.MoveDirectory(ctx, r.Source, r.Retired, selected); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "zcode-prefix-isolated"); err != nil {
			return err
		}
	} else if !errors.Is(sourceErr, fs.ErrNotExist) {
		return sourceErr
	} else if errors.Is(retiredErr, fs.ErrNotExist) {
		return nil
	} else if retiredErr != nil {
		return retiredErr
	}
	metadata, err := s.home.SelectMetadata(ctx, r.Retired, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	if err != nil || facts.NativeID != r.Tree.RootID || !privateFactsMatch(facts, "directory", 0700) {
		return errors.Join(ErrRecovery, err)
	}
	baseGuard := guard
	guard = func() error {
		if err := baseGuard(); err != nil {
			return err
		}
		if *w == nil || (*w).version == nil {
			return ErrRecovery
		}
		if err := (*w).version.Check(ctx, s.home, s.compactionControl()); err != nil {
			return err
		}
		return metadata.CheckDirectory(ctx, s.home, r.Retired)
	}
	if err := s.privateCompactionInventory(ctx, *r); err != nil {
		return err
	}
	for n := range r.Tree.Files {
		f := &r.Tree.Files[n]
		name := path.Join(r.Retired, f.Path)
		if !canonicalZcodeRelative(f.Path) || f.Mode != 0600 || !nativeIDPattern.MatchString(f.NativeID) || !hashPattern.MatchString(f.SHA256) {
			return ErrRecovery
		}
		if err := guard(); err != nil {
			return err
		}
		if err := s.privateCompactionInventory(ctx, *r); err != nil {
			return err
		}
		if f.Publication != nil {
			p := f.Publication
			if p.Root != s.home.Fingerprint() || p.Path != name || p.FileID != f.NativeID || p.SHA != f.SHA256 || p.Mode != f.Mode || path.Dir(p.Anchor) != path.Dir(name) || path.Dir(p.Temporary) != path.Dir(name) {
				return ErrRecovery
			}
		}
		if f.Removal != nil {
			if f.Publication == nil || safeio.ValidateRemovalProof(*f.Removal) != nil || f.Removal.Original != name || f.Removal.SHA256 != f.SHA256 || f.Removal.MaxBytes != maxMetadataBytes {
				return ErrRecovery
			}
			if err := s.home.RecoverRemovalProof(ctx, *f.Removal, func() error {
				if err := guard(); err != nil {
					return err
				}
				return s.home.CheckPublicationFile(ctx, *f.Publication, path.Join(f.Removal.PrivatePath, "value"))
			}); err != nil {
				return err
			}
		}
		_, err := s.home.EntryKind(name)
		if err == nil {
			raw, input, err := s.zcodeSelectPrivateInput(ctx, s.home, name, maxMetadataBytes)
			if err != nil {
				return err
			}
			facts, err := input.Facts()
			if err != nil || facts.NativeID != f.NativeID || facts.SHA256 != f.SHA256 || digest(raw) != f.SHA256 {
				_ = input.Close()
				return errors.Join(ErrRecovery, err)
			}
			if f.Publication == nil {
				proof, err := s.home.AnchorInput(ctx, name, f.SHA256, 0600, input)
				if err != nil {
					_ = input.Close()
					return err
				}
				f.Publication = &proof
				if err := s.saveCompaction(ctx, w, *r); err != nil {
					_ = input.Close()
					return err
				}
			}
			if err := input.Close(); err != nil {
				return err
			}
			if err := s.home.RemovePublishedWithProof(ctx, *f.Publication, maxMetadataBytes, func(proof safeio.RemovalProof) error { f.Removal = &proof; return s.saveCompaction(ctx, w, *r) }, guard); err != nil {
				return err
			}
			if err := checkpoint(ctx, s.options, "zcode-prefix-removed-file"); err != nil {
				return err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		} else if f.Removal == nil {
			return ErrRecovery
		}
		if f.Publication != nil {
			if err := guard(); err != nil {
				return err
			}
			if err := s.home.CleanupPublication(ctx, *f.Publication); err != nil {
				return err
			}
		}
	}
	if err := guard(); err != nil {
		return err
	}
	if err := s.privateCompactionInventory(ctx, *r); err != nil {
		return err
	}
	directories := append([]zcodePrivateDirectory(nil), r.Tree.Directories...)
	directories = append(directories, zcodePrivateDirectory{".", r.Tree.RootID})
	sort.Slice(directories, func(a, b int) bool { return len(directories[a].Path) > len(directories[b].Path) })
	for _, d := range directories {
		name := r.Retired
		if d.Path != "." {
			name = path.Join(name, d.Path)
		}
		selected, err := s.home.OpenDirectory(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		id, err := safeio.DirectoryIdentity(selected)
		if err != nil || id != d.NativeID {
			_ = selected.Close()
			return errors.Join(ErrRecovery, err)
		}
		if err := guard(); err != nil {
			_ = selected.Close()
			return err
		}
		err = s.home.RemoveEmptyDirectory(ctx, name, selected)
		closeErr := selected.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	return nil
}

func (s *selected) prefixHeadGuard(ctx context.Context, records []zcodeTransferRecord) (func() error, func() error, error) {
	if len(records) == 0 {
		return nil, nil, ErrRecovery
	}
	head := records[len(records)-1]
	actor := s
	if actor.binding != head.intent.New.Binding && s.zcode.transfer != nil {
		actor = s.zcode.transfer.old
	}
	if actor == nil || actor.binding != head.intent.New.Binding || !head.settled || head.commit == nil {
		return nil, nil, ErrRecovery
	}
	current, err := readWire(ctx, actor.home, actor.currentPath)
	if err != nil {
		return nil, nil, err
	}
	var held []*wire
	held = append(held, current)
	closeHeld := func() error {
		var err error
		for _, w := range held {
			err = errors.Join(err, closeTransferWire(w))
		}
		return err
	}
	r, err := actor.decodeReceipt(current.raw)
	if err != nil {
		_ = closeHeld()
		return nil, nil, err
	}
	floor, err := actor.floor(ctx)
	if err != nil || floor.ID != r.TransactionID || floor.ReceiptSHA256 != digest(current.raw) || floor.Revision != r.Revision {
		_ = closeHeld()
		return nil, nil, errors.Join(ErrRecovery, err)
	}
	for _, name := range []string{actor.intentPath(r.TransactionID), actor.terminalPath(r.TransactionID)} {
		w, err := readWire(ctx, actor.home, name)
		if err != nil {
			_ = closeHeld()
			return nil, nil, err
		}
		held = append(held, w)
	}
	guard := func() error {
		if err := actor.checkRoots(ctx, true); err != nil {
			return err
		}
		if err := actor.checkZcodeSDK(ctx); err != nil {
			return err
		}
		for _, w := range held {
			if !w.present || w.version == nil {
				return ErrRecovery
			}
			if err := w.version.Check(ctx, actor.home, w.path); err != nil {
				return err
			}
		}
		if err := actor.validateZcodeTransferCommit(ctx, head); err != nil {
			return err
		}
		if err := actor.verifyZcodeProjection(ctx, r); err != nil {
			return err
		}
		for _, p := range r.Resources {
			if !actor.zcodeDocument(p.Path) {
				if err := actor.target.CheckPublication(ctx, p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := guard(); err != nil {
		_ = closeHeld()
		return nil, nil, err
	}
	return guard, closeHeld, nil
}

func (s *selected) maintainZcodePrefix(ctx context.Context) (returned error) {
	if s.zcode == nil {
		return nil
	}
	principal := s.zcodePrincipal()
	if _, err := s.home.EntryKind(principal); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if t := s.zcode.transfer; t != nil && t.prefixLease != nil {
		return s.maintainZcodePrefixLocked(ctx, t.prefixLease)
	}
	release, err := s.home.LockExisting(ctx, principal+"/.lock")
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, release()) }()
	return s.maintainZcodePrefixLocked(ctx, &zcodePrincipalLease{principal, release})
}

func (s *selected) maintainZcodePrefixLocked(ctx context.Context, lease *zcodePrincipalLease) (returned error) {
	if lease == nil || lease.principal != s.zcodePrincipal() || lease.release == nil {
		return ErrConflict
	}
	records, wires, err := s.readZcodeTransfers(ctx)
	if err != nil {
		return err
	}
	defer func() {
		for _, w := range wires {
			returned = errors.Join(returned, closeTransferWire(w))
		}
	}()
	if len(records) == 0 || !records[len(records)-1].settled {
		return nil
	}
	guard, closeGuard, err := s.prefixHeadGuard(ctx, records)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, closeGuard()) }()
	checkpoints, err := s.readPrefixCheckpoints(ctx)
	if err != nil {
		return err
	}
	defer func(inputs []zcodeCheckpointInput) {
		for _, c := range inputs {
			for _, w := range c.inputs {
				returned = errors.Join(returned, closeTransferWire(w))
			}
		}
	}(checkpoints)
	// A durable descriptor proves the exact originally intended checkpoint
	// object. Complete it only under these original target/unit/principal
	// locks, after rechecking the retained active head and planned old trees.
	for n := range checkpoints {
		if checkpoints[n].pending {
			planned := checkpoints[n]
			if err := s.checkPrefixCheckpointInput(ctx, planned); err != nil {
				return err
			}
			if err := s.verifyCheckpointPlan(ctx, planned.value, records); err != nil {
				return err
			}
			var publication zcodeCheckpointPublication
			decodeErr := strictjson.Decode(planned.inputs[0].raw, &publication)
			if decodeErr != nil || !s.validCheckpointPublication(planned.name, publication.Proof) || publication.SHA256 != digest(planned.raw) {
				return errors.Join(ErrRecovery, decodeErr)
			}
			if err := guard(); err != nil {
				return err
			}
			if err := s.checkPrefixCheckpointInputs(ctx, checkpoints); err != nil {
				return err
			}
			if err := s.checkPrefixCheckpointInput(ctx, planned); err != nil {
				return err
			}
			if err := s.home.RestorePreviousPublication(ctx, publication.Proof, nil); err != nil {
				return err
			}
			if err := s.home.ConfirmFileDurable(ctx, planned.name, digest(planned.raw), maxMetadataBytes); err != nil {
				return err
			}
			checkpoints[n].pending = false
		}
	}
	var latest *zcodeCheckpointInput
	for n := range checkpoints {
		if !checkpoints[n].pending {
			latest = &checkpoints[n]
		}
	}
	if latest != nil {
		if err := s.collectCheckpointPrefix(ctx, *latest, checkpoints, guard); err != nil {
			return err
		}
		// Collection can have completed a previously published checkpoint.
		// Rebuild the active suffix rather than treating removed prefix rows as
		// a new compaction candidate or pinning a deleted old checkpoint.
		refreshed, extra, err := s.readZcodeTransfers(ctx)
		if err != nil {
			return err
		}
		records = refreshed
		defer func(inputs []*wire) {
			for _, w := range inputs {
				returned = errors.Join(returned, closeTransferWire(w))
			}
		}(extra)
		fresh, err := s.readPrefixCheckpoints(ctx)
		if err != nil {
			return err
		}
		checkpoints = fresh
		defer func(inputs []zcodeCheckpointInput) {
			for _, c := range inputs {
				for _, w := range c.inputs {
					returned = errors.Join(returned, closeTransferWire(w))
				}
			}
		}(fresh)
		latest = nil
		for n := range checkpoints {
			if !checkpoints[n].pending {
				latest = &checkpoints[n]
			}
		}
	}
	if len(records) < zcodeCheckpointThreshold {
		if err := guard(); err != nil {
			return err
		}
		return s.checkPrefixCheckpointInputs(ctx, checkpoints)
	}
	for _, record := range records {
		if !record.settled {
			return nil
		}
	}
	if zcodeCheckpointKeep < 1 || len(records) <= zcodeCheckpointKeep {
		return ErrConflict
	}
	drops := records[:len(records)-zcodeCheckpointKeep]
	witness := records[len(drops)]
	c := zcodePrefixCheckpoint{Format: zcodeCheckpointFormat, Principal: s.zcodePrincipal(), HomeSHA: s.binding.HomeSHA256, HomeID: s.binding.HomeID, Through: drops[len(drops)-1].intent.Revision, LastIntentSHA: digest(drops[len(drops)-1].raw), WitnessID: witness.intent.ID, WitnessIntentSHA: digest(witness.raw)}
	if latest != nil {
		c.PreviousCheckpointSHA = digest(latest.raw)
	}
	for _, record := range drops {
		tree, err := s.snapshotTransferPrivateTree(ctx, record)
		if err != nil {
			return err
		}
		c.Drops = append(c.Drops, zcodeCheckpointDrop{record.intent.ID, record.intent.Revision, digest(record.raw), tree.RootID, checkpointCanonicalTreeHash(tree.Files, tree.Directories)})
	}
	if len(checkpoints) >= 2 {
		oldest := checkpoints[0]
		tree, err := s.snapshotCheckpointPrivateTree(ctx, oldest)
		if err != nil {
			return err
		}
		c.ObsoleteCheckpoints = []zcodeCheckpointTree{{path.Base(path.Dir(oldest.name)), tree.RootID, checkpointCanonicalTreeHash(tree.Files, tree.Directories)}}
	}
	checkPlan := func() error {
		if err := guard(); err != nil {
			return err
		}
		if err := s.checkPrefixCheckpointInputs(ctx, checkpoints); err != nil {
			return err
		}
		return s.verifyCheckpointPlan(ctx, c, records)
	}
	published, err := s.publishPrefixCheckpoint(ctx, c, checkPlan)
	if err != nil {
		return err
	}
	if err := checkpoint(ctx, s.options, "zcode-prefix-checkpoint-published"); err != nil {
		return err
	}
	// Keep previously selected certificates across publication as well. The
	// following read authenticates the new certificate, never a replacement
	// of an existing predecessor or its descriptor.
	if err := s.checkPrefixCheckpointInputs(ctx, checkpoints); err != nil {
		return err
	}
	newRaw := encode(c)
	// Keep the actual published proof across the callback. A digest-only
	// reread could adopt an equal-byte replacement and retire the only prefix
	// that still authenticates the active route.
	fresh, err := s.readPrefixCheckpoints(ctx)
	if err != nil {
		return err
	}
	defer func() {
		for _, checkpoint := range fresh {
			for _, input := range checkpoint.inputs {
				returned = errors.Join(returned, closeTransferWire(input))
			}
		}
	}()
	var newInput *zcodeCheckpointInput
	for n := range fresh {
		if fresh[n].name == published.Path {
			if newInput != nil || fresh[n].pending || !bytes.Equal(fresh[n].raw, newRaw) || len(fresh[n].inputs) != 2 {
				return ErrRecovery
			}
			newInput = &fresh[n]
		}
	}
	if newInput == nil || !bytes.Equal(newInput.inputs[0].raw, encode(zcodeCheckpointPublication{zcodeCheckpointFormat, digest(newRaw), published})) {
		return ErrRecovery
	}
	checkpointGuard := func() error {
		if err := guard(); err != nil {
			return err
		}
		return s.checkRetainedPrefixInputs(ctx, *newInput, fresh)
	}
	if err := checkpointGuard(); err != nil {
		return err
	}
	if err := s.home.ConfirmFileDurable(ctx, newInput.name, digest(newRaw), maxMetadataBytes); err != nil {
		return err
	}
	if err := s.collectCheckpointPrefix(ctx, *newInput, fresh, guard); err != nil {
		return err
	}
	return checkpointGuard()
}

func (s *selected) verifyCheckpointPlan(ctx context.Context, c zcodePrefixCheckpoint, records []zcodeTransferRecord) error {
	if !s.validCheckpoint(c) || len(c.Drops) >= len(records) {
		return ErrRecovery
	}
	for n, d := range c.Drops {
		r := records[n]
		if !r.settled || r.intent.ID != d.ID || r.intent.Revision != d.Revision || digest(r.raw) != d.IntentSHA {
			return ErrRecovery
		}
		tree, err := s.snapshotTransferPrivateTree(ctx, r)
		if err != nil {
			return err
		}
		if tree.RootID != d.DirectoryID || checkpointCanonicalTreeHash(tree.Files, tree.Directories) != d.TreeSHA {
			return ErrRecovery
		}
	}
	witness := records[len(c.Drops)]
	if witness.intent.ID != c.WitnessID || witness.intent.Revision != c.Through+1 || digest(witness.raw) != c.WitnessIntentSHA || witness.intent.Previous != c.LastIntentSHA {
		return ErrRecovery
	}
	for _, old := range c.ObsoleteCheckpoints {
		name := path.Join(s.zcodePrincipal(), ".checkpoints", old.Name, "checkpoint.json")
		raw, w, err := s.zcodeSelectPrivateInput(ctx, s.home, name, maxMetadataBytes)
		if err != nil {
			return err
		}
		closeErr := w.Close()
		if closeErr != nil {
			return closeErr
		}
		var value zcodePrefixCheckpoint
		if strictjson.Decode(raw, &value) != nil || checkpointFileName(value.Through, raw) != old.Name {
			return ErrRecovery
		}
		tree, err := s.snapshotCheckpointPrivateTree(ctx, zcodeCheckpointInput{value: value, raw: raw, name: name})
		if err != nil {
			return err
		}
		if tree.RootID != old.DirectoryID || checkpointCanonicalTreeHash(tree.Files, tree.Directories) != old.TreeSHA {
			return ErrRecovery
		}
	}
	return nil
}

func (s *selected) collectCheckpointPrefix(ctx context.Context, latest zcodeCheckpointInput, checkpoints []zcodeCheckpointInput, guard func() error) (returned error) {
	headGuard := guard
	guard = func() error {
		if err := headGuard(); err != nil {
			return err
		}
		return s.checkRetainedPrefixInputs(ctx, latest, checkpoints)
	}
	if err := guard(); err != nil {
		return err
	}
	if _, err := s.home.RecoverFixed(ctx, s.compactionControl()); err != nil {
		return err
	}
	w, err := s.readCompactionControl(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if w != nil {
			returned = errors.Join(returned, closeTransferWire(w))
		}
	}()
	if w.present {
		var prior zcodePrefixMaintenance
		if strictjson.DecodeBounded(w.raw, &prior, zcodeCompactionLimit) != nil {
			return ErrRecovery
		}
		if s.validCompactionSubject(prior, latest, checkpoints) {
			if err := s.resumeCompactionTree(ctx, &prior, &w, guard); err != nil {
				return err
			}
		} else {
			// A completed controller can remain after its owner checkpoint is
			// superseded. Reuse it only when both exact subject names are absent;
			// no phase/status field can authorize skipping an existing object.
			if prior.Format != zcodeCompactionFormat || prior.Principal != s.zcodePrincipal() || !hashPattern.MatchString(prior.CheckpointSHA) || prior.Retired != path.Join(prior.Principal, ".maintenance/retired", path.Base(prior.Source)) || !nativeIDPattern.MatchString(prior.Tree.RootID) {
				return ErrRecovery
			}
			knownOwner := false
			for _, c := range checkpoints {
				knownOwner = knownOwner || digest(c.raw) == prior.CheckpointSHA
			}
			if !knownOwner {
				return ErrRecovery
			}
			if !strings.HasPrefix(prior.Source, prior.Principal+"/") || strings.Contains(prior.Source, "/../") {
				return ErrRecovery
			}
			for _, name := range []string{prior.Source, prior.Retired} {
				if _, err := s.home.EntryKind(name); !errors.Is(err, fs.ErrNotExist) {
					return errors.Join(ErrRecovery, err)
				}
			}
		}
	}
	for _, drop := range latest.value.Drops {
		source := transferRootPath(s.zcodePrincipal(), drop.ID)
		if _, err := s.home.EntryKind(source); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		// The immutable checkpoint binds the original whole tree. Reconstruct
		// only this known covered metadata envelope, never a shared quarantine.
		tree, err := s.snapshotCoveredPrivateTree(ctx, source)
		if err != nil {
			return err
		}
		if tree.RootID != drop.DirectoryID || checkpointCanonicalTreeHash(tree.Files, tree.Directories) != drop.TreeSHA {
			return ErrRecovery
		}
		record := zcodePrefixMaintenance{zcodeCompactionFormat, s.zcodePrincipal(), digest(latest.raw), source, path.Join(s.zcodePrincipal(), ".maintenance/retired", drop.ID), tree}
		if err := guard(); err != nil {
			return err
		}
		if err := s.saveCompaction(ctx, &w, record); err != nil {
			return err
		}
		if err := s.resumeCompactionTree(ctx, &record, &w, guard); err != nil {
			return err
		}
	}
	// The highest two checkpoints remain immutable route witnesses. Only an
	// older checkpoint selected from this authenticated set is collectible.
	for _, old := range latest.value.ObsoleteCheckpoints {
		source := path.Join(s.zcodePrincipal(), ".checkpoints", old.Name)
		if _, err := s.home.EntryKind(source); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		tree, err := s.snapshotCoveredPrivateTree(ctx, source)
		if err != nil {
			return err
		}
		if tree.RootID != old.DirectoryID || checkpointCanonicalTreeHash(tree.Files, tree.Directories) != old.TreeSHA {
			return ErrRecovery
		}
		record := zcodePrefixMaintenance{zcodeCompactionFormat, s.zcodePrincipal(), digest(latest.raw), source, path.Join(s.zcodePrincipal(), ".maintenance/retired", path.Base(source)), tree}
		if !s.validCompactionSubject(record, latest, checkpoints) {
			return ErrRecovery
		}
		if err := s.saveCompaction(ctx, &w, record); err != nil {
			return err
		}
		if err := s.resumeCompactionTree(ctx, &record, &w, guard); err != nil {
			return err
		}
	}
	return guard()
}

func (s *selected) snapshotCoveredPrivateTree(ctx context.Context, root string) (zcodePrivateTree, error) {
	// Whole-tree names/identities/hashes must match the already committed
	// checkpoint digest before this snapshot can authorize any collection.
	return s.snapshotPrivateTree(ctx, root, func(name string) bool { return canonicalZcodeRelative(name) }, func(name string) bool { return name == "." || canonicalZcodeRelative(name) })
}

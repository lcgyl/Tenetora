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

const retentionFormat = "tenetora-go-install-unit-retention-v1"

// One retirement envelope embeds at most two bounded wire files as base64
// (8/3 of maxMetadataBytes), plus its fixed binding and two file proofs.
const retentionMetadataLimit = 3 * maxMetadataBytes
const retentionThreshold = maxTransactions - 16
const retentionBatch = 8

var errUnprovenRetirement = errors.New("unproven preparation or foreign data in transaction maintenance; all objects preserved; manual inspection required")

type transactionRetentionError struct{ cause error }

func (e *transactionRetentionError) Error() string {
	return "installation transaction maintenance requires recovery: " + e.cause.Error()
}
func (e *transactionRetentionError) Unwrap() error { return errors.Join(ErrRecovery, e.cause) }

type retiredMetadata struct {
	Name        string                   `json:"name"`
	NativeID    string                   `json:"native_id"`
	SHA256      string                   `json:"sha256"`
	Publication *safeio.PublicationProof `json:"publication,omitempty"`
	Removal     *safeio.RemovalProof     `json:"removal,omitempty"`
}
type transactionRetirement struct {
	Format          string            `json:"format"`
	Binding         binding           `json:"binding"`
	Transaction     string            `json:"transaction"`
	DirectoryID     string            `json:"directory_id"`
	RetiredParentID string            `json:"retired_parent_id,omitempty"`
	Settled         bool              `json:"settled,omitempty"`
	IntentRaw       []byte            `json:"intent_raw"`
	TerminalRaw     []byte            `json:"terminal_raw"`
	Files           []retiredMetadata `json:"files"`
}

func (s *selected) retentionPath() string        { return s.unitDir + "/maintenance.json" }
func (s *selected) retiredPath(id string) string { return s.unitDir + "/maintenance-retired/" + id }
func (s *selected) readRetentionWire(ctx context.Context) (*wire, error) {
	name := s.retentionPath()
	raw, input, err := s.home.SelectInput(ctx, name, retentionMetadataLimit, safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) {
		return &wire{path: name}, nil
	}
	if err != nil {
		return nil, err
	}
	confirmed, err := s.home.ReadInput(ctx, name, retentionMetadataLimit, input)
	if err != nil || !bytes.Equal(raw, confirmed) {
		_ = input.Close()
		return nil, errors.Join(ErrRecovery, err)
	}
	return &wire{path: name, present: true, raw: raw, version: input}, nil
}
func (s *selected) saveRetention(ctx context.Context, w **wire, record transactionRetirement) error {
	raw := encode(record)
	if len(raw) > retentionMetadataLimit {
		return ErrConflict
	}
	if *w == nil {
		var err error
		*w, err = s.readRetentionWire(ctx)
		if err != nil {
			return err
		}
	}
	prior := *w
	if prior.version != nil {
		if err := prior.version.Check(ctx, s.home, s.retentionPath()); err != nil {
			return err
		}
	}
	var err error
	if prior.present {
		err = s.home.ReplaceInput(ctx, s.retentionPath(), digest(prior.raw), 0600, prior.version, raw, 0600, retentionMetadataLimit)
	} else {
		err = s.home.PublishModeContext(ctx, s.retentionPath(), raw, 0600)
	}
	if err != nil {
		return err
	}
	closeErr := closeTransferWire(prior)
	*w = nil
	next, readErr := s.readRetentionWire(ctx)
	if readErr != nil {
		return errors.Join(closeErr, readErr)
	}
	*w = next
	return errors.Join(closeErr, s.home.ConfirmFileDurable(ctx, s.retentionPath(), digest(raw), retentionMetadataLimit))
}

func (s *selected) validateRetirement(r transactionRetirement, refs *transactionReferences) error {
	if r.Format != retentionFormat || r.Binding != s.binding || !idPattern.MatchString(r.Transaction) || !nativeIDPattern.MatchString(r.DirectoryID) || len(r.Files) != 2 || r.Settled && r.RetiredParentID == "" || r.RetiredParentID != "" && !nativeIDPattern.MatchString(r.RetiredParentID) || refs.transactions[s.binding.UnitID+"/"+r.Transaction] {
		return ErrRecovery
	}
	i, err := s.decodeIntent(r.IntentRaw, r.Transaction)
	if err != nil {
		return err
	}
	if _, err := s.decodeTerminal(r.TerminalRaw, r.Transaction, i, digest(r.IntentRaw)); err != nil {
		return err
	}
	for n, name := range []string{"intent.json", "terminal.json"} {
		f := r.Files[n]
		raw := r.IntentRaw
		if n == 1 {
			raw = r.TerminalRaw
		}
		if f.Name != name || !nativeIDPattern.MatchString(f.NativeID) || f.SHA256 != digest(raw) {
			return ErrRecovery
		}
		if p := f.Publication; p != nil {
			if p.Format != "tenetora-go-publication-v1" || p.Root != s.home.Fingerprint() || p.Path != path.Join(s.retiredPath(r.Transaction), name) || p.FileID != f.NativeID || p.ParentID != r.DirectoryID || p.SHA != f.SHA256 || p.Mode != 0600 || p.NativeProfile != "" || path.Dir(p.Anchor) != path.Dir(p.Path) || path.Dir(p.Temporary) != path.Dir(p.Path) || !strings.HasPrefix(path.Base(p.Anchor), ".tenetora-init-pub-") || !idPattern.MatchString(strings.TrimPrefix(path.Base(p.Anchor), ".tenetora-init-pub-")) || !strings.HasPrefix(path.Base(p.Temporary), ".tenetora-write-") || !idPattern.MatchString(strings.TrimPrefix(path.Base(p.Temporary), ".tenetora-write-")) {
				return ErrRecovery
			}
		}
		if r.Settled && f.Removal == nil {
			return ErrRecovery
		}
		if p := f.Removal; p != nil {
			if f.Publication == nil || safeio.ValidateRemovalProof(*p) != nil || p.Original != f.Publication.Path || p.SHA256 != f.SHA256 || !removalMatchesPublication(*p, *f.Publication) || (p.MaxBytes != maxMetadataBytes && p.MaxBytes != 256*1024) || path.Dir(p.PrivatePath) != s.retiredPath(r.Transaction) {
				return ErrRecovery
			}
		}
	}
	return nil
}

func (s *selected) retirementInventory(ctx context.Context, r transactionRetirement) error {
	entries, err := s.home.ReadDirBounded(ctx, s.retiredPath(r.Transaction), 12)
	if err != nil {
		return err
	}
	allowed := map[string]bool{"intent.json": true, "terminal.json": true}
	for _, f := range r.Files {
		if p := f.Publication; p != nil {
			allowed[path.Base(p.Anchor)] = true
			allowed[path.Base(p.Temporary)] = true
		}
		if p := f.Removal; p != nil {
			allowed[path.Base(p.PrivatePath)] = true
			allowed[path.Base(p.PrivatePath)+".receipt.json"] = true
		}
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return errors.Join(ErrRecovery, errUnprovenRetirement)
		}
	}
	return nil
}

// Authenticate every remaining original before the first sibling mutation.
// A recorded capture/discard is checked without completing it here.
func (s *selected) checkRetirementFiles(ctx context.Context, record transactionRetirement) error {
	if err := s.retirementInventory(ctx, record); err != nil {
		return err
	}
	for _, f := range record.Files {
		if f.Removal != nil {
			if f.Publication == nil {
				return ErrRecovery
			}
			if err := s.home.CheckPublicationRemoval(ctx, *f.Publication, *f.Removal); err != nil {
				return err
			}
			continue
		}
		name := path.Join(s.retiredPath(record.Transaction), f.Name)
		raw, input, err := s.selectRetirementInput(ctx, name, f)
		if err != nil {
			return err
		}
		err = errors.Join(input.Check(ctx, s.home, name), input.Close())
		if err != nil || digest(raw) != f.SHA256 {
			return errors.Join(ErrRecovery, err)
		}
		if f.Publication != nil {
			if err := s.home.CheckPublication(ctx, *f.Publication); err != nil {
				return err
			}
			if _, err := s.home.EntryKind(f.Publication.Temporary); err == nil {
				if err := s.home.CheckPublicationFile(ctx, *f.Publication, f.Publication.Temporary); err != nil {
					return err
				}
			} else if !errors.Is(err, fs.ErrNotExist) || safeio.HasGateCompletionFailure(err) {
				return err
			}
		}
	}
	return s.retirementInventory(ctx, record)
}

func (s *selected) resumeRetirement(ctx context.Context, record *transactionRetirement, w **wire, refs *transactionReferences) (returned error) {
	if err := s.validateRetirement(*record, refs); err != nil {
		return err
	}
	original := path.Join(s.unitDir, "transactions", record.Transaction)
	retired := s.retiredPath(record.Transaction)
	skip := map[string]bool{s.intentPath(record.Transaction): true, s.terminalPath(record.Transaction): true}
	guard := func() error {
		if err := s.checkTransactionReferences(ctx, refs, skip); err != nil {
			return err
		}
		if *w == nil || (*w).version == nil {
			return ErrRecovery
		}
		return (*w).version.Check(ctx, s.home, s.retentionPath())
	}
	if err := guard(); err != nil {
		return err
	}
	_, sourceErr := s.home.EntryKind(original)
	_, retiredErr := s.home.EntryKind(retired)
	if record.Settled && (sourceErr == nil || retiredErr == nil) {
		return ErrRecovery
	}
	if sourceErr == nil {
		if !errors.Is(retiredErr, fs.ErrNotExist) {
			return errors.Join(ErrRecovery, retiredErr)
		}
		selected, err := s.home.OpenDirectory(original)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		id, err := safeio.DirectoryIdentity(selected)
		if err != nil || id != record.DirectoryID {
			return errors.Join(ErrRecovery, err)
		}
		metadata, err := s.home.SelectMetadata(ctx, original, safeio.MetadataPrivateOwned)
		if err != nil {
			return err
		}
		facts, err := metadata.Facts()
		closeErr := metadata.Close()
		if err != nil || closeErr != nil || !privateFactsMatch(facts, "directory", 0700) || facts.NativeID != record.DirectoryID {
			return errors.Join(ErrRecovery, err, closeErr)
		}
		entries, err := s.home.ReadDirBounded(ctx, original, 3)
		if err != nil || len(entries) != 2 {
			return errors.Join(ErrRecovery, errUnprovenRetirement, err)
		}
		for _, f := range record.Files {
			name := path.Join(original, f.Name)
			raw, input, err := s.selectRetirementInput(ctx, name, f)
			if err != nil {
				return err
			}
			facts, e := input.Facts()
			checkErr := input.Check(ctx, s.home, name)
			closeErr := input.Close()
			if e != nil || checkErr != nil || closeErr != nil || facts.NativeID != f.NativeID || facts.SHA256 != f.SHA256 || digest(raw) != f.SHA256 {
				return errors.Join(ErrRecovery, e, checkErr, closeErr)
			}
		}
		if err := checkpoint(ctx, s.options, "retention-before-isolate"); err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		// The Windows private move deliberately cannot create arbitrary parents.
		// Establish this collector's private destination only after its durable
		// retirement envelope and reference fences already exist.
		if err := s.confirmRetirementParent(ctx, record, w, guard, true, false); err != nil {
			return err
		}
		if err := refs.releaseRetirementInputs(ctx, s, *record); err != nil {
			return err
		}
		if err := s.home.MoveDirectory(ctx, original, retired, selected); err != nil {
			return err
		}
		if err := checkpoint(ctx, s.options, "retention-isolated"); err != nil {
			return err
		}
	} else if !errors.Is(sourceErr, fs.ErrNotExist) {
		return sourceErr
	} else if errors.Is(retiredErr, fs.ErrNotExist) {
		// The empty directory can be gone even when its final real parent
		// flush failed. Reconfirm that exact journaled private parent before
		// treating namespace absence as a completed retirement.
		if record.RetiredParentID != "" {
			return s.settleRetirement(ctx, record, w, guard)
		}
		return errors.Join(ErrRecovery, errUnprovenRetirement) // No original parent witness can be recreated from absence.
	} else if retiredErr != nil {
		return retiredErr
	}
	directory, err := s.home.OpenDirectory(retired)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, directory.Close()) }()
	id, err := safeio.DirectoryIdentity(directory)
	if err != nil || id != record.DirectoryID {
		return errors.Join(ErrRecovery, err)
	}
	metadata, err := s.home.SelectMetadata(ctx, retired, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	if err != nil || !privateFactsMatch(facts, "directory", 0700) || facts.NativeID != record.DirectoryID {
		return errors.Join(ErrRecovery, err)
	}
	if err := s.confirmRetirementParent(ctx, record, w, guard, false, false); err != nil {
		return err
	}
	previousGuard := guard
	guard = func() error {
		if err := previousGuard(); err != nil {
			return err
		}
		if err := metadata.CheckDirectory(ctx, s.home, retired); err != nil {
			return err
		}
		return s.checkRetirementFiles(ctx, *record)
	}
	if err := guard(); err != nil {
		return err
	}
	for n := range record.Files {
		f := &record.Files[n]
		name := path.Join(retired, f.Name)
		if err := guard(); err != nil {
			return err
		}
		if err := s.retirementInventory(ctx, *record); err != nil {
			return err
		}
		if f.Removal != nil {
			captureGuard := func() error {
				if err := guard(); err != nil {
					return err
				}
				return s.home.CheckPublicationFile(ctx, *f.Publication, path.Join(f.Removal.PrivatePath, "value"))
			}
			if err := s.home.RecoverRemovalProof(ctx, *f.Removal, captureGuard); err != nil {
				return err
			}
		}
		_, existsErr := s.home.EntryKind(name)
		if existsErr == nil {
			raw, input, err := s.selectRetirementInput(ctx, name, *f)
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
				if err := checkpoint(ctx, s.options, "retention-unproved-anchor"); err != nil {
					_ = input.Close()
					return err
				}
				f.Publication = &proof
				if err := s.saveRetention(ctx, w, *record); err != nil {
					_ = input.Close()
					return err
				}
			}
			if err := input.Close(); err != nil {
				return err
			}
			capturedGuard := func() error {
				if err := checkpoint(ctx, s.options, "retention-captured:"+f.Name); err != nil {
					return err
				}
				return guard()
			}
			if err := s.home.RemovePublishedWithProof(ctx, *f.Publication, maxMetadataBytes, func(proof safeio.RemovalProof) error {
				if err := checkpoint(ctx, s.options, "retention-unproved-removal-carrier"); err != nil {
					return err
				}
				f.Removal = &proof
				return s.saveRetention(ctx, w, *record)
			}, capturedGuard); err != nil {
				return err
			}
			if err := checkpoint(ctx, s.options, "retention-removed:"+f.Name); err != nil {
				return err
			}
		} else if !errors.Is(existsErr, fs.ErrNotExist) {
			return existsErr
		} else if f.Removal == nil {
			return ErrRecovery
		}
		if f.Publication != nil {
			if err := s.home.CleanupPublication(ctx, *f.Publication); err != nil {
				return err
			}
		}
	}
	if err := guard(); err != nil {
		return err
	}
	if err := s.retirementInventory(ctx, *record); err != nil {
		return err
	}
	if err := checkpoint(ctx, s.options, "retention-before-empty-directory"); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if err := s.home.RemoveEmptyDirectory(ctx, retired, directory); err != nil {
		return err
	}
	if err := checkpoint(ctx, s.options, "retention-after-empty-directory"); err != nil {
		return err
	}
	return s.settleRetirement(ctx, record, w, previousGuard)
}

func (s *selected) maintainTransactions(ctx context.Context, previous *operation, current receipt, currentRaw []byte) (returned error) {
	name := s.retentionPath()
	if _, err := s.home.RecoverFixed(ctx, name); err != nil {
		return err
	}
	w, err := s.readRetentionWire(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if w != nil {
			returned = errors.Join(returned, closeTransferWire(w))
		}
	}()
	refs, err := s.transactionReferences(ctx, previous, current, currentRaw)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, refs.close()) }()
	if w.present {
		var record transactionRetirement
		if strictjson.DecodeBounded(w.raw, &record, retentionMetadataLimit) != nil {
			return ErrRecovery
		}
		if err := s.resumeRetirement(ctx, &record, &w, refs); err != nil {
			return err
		}
		if err := refs.releaseRetired(s, record.Transaction); err != nil {
			return err
		}
	}
	if len(refs.records) < retentionThreshold {
		return nil
	}
	eligible := []retainedTransaction{}
	for _, record := range refs.records {
		if record.terminalWire.present && !refs.transactions[s.binding.UnitID+"/"+record.id] {
			eligible = append(eligible, record)
		}
	}
	sort.Slice(eligible, func(a, b int) bool {
		if eligible[a].intent.Revision != eligible[b].intent.Revision {
			return eligible[a].intent.Revision < eligible[b].intent.Revision
		}
		return eligible[a].id < eligible[b].id
	})
	if len(eligible) > retentionBatch {
		eligible = eligible[:retentionBatch]
	}
	for _, candidate := range eligible {
		if err := s.checkTransactionReferences(ctx, refs, nil); err != nil {
			return err
		}
		folder := path.Join(s.unitDir, "transactions", candidate.id)
		directory, err := s.home.OpenDirectory(folder)
		if err != nil {
			return err
		}
		id, err := safeio.DirectoryIdentity(directory)
		closeErr := directory.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		intentFacts, err := candidate.intentWire.version.Facts()
		if err != nil {
			return err
		}
		terminalFacts, err := candidate.terminalWire.version.Facts()
		if err != nil {
			return err
		}
		record := transactionRetirement{Format: retentionFormat, Binding: s.binding, Transaction: candidate.id, DirectoryID: id, IntentRaw: append([]byte(nil), candidate.intentWire.raw...), TerminalRaw: append([]byte(nil), candidate.terminalWire.raw...), Files: []retiredMetadata{{Name: "intent.json", NativeID: intentFacts.NativeID, SHA256: intentFacts.SHA256}, {Name: "terminal.json", NativeID: terminalFacts.NativeID, SHA256: terminalFacts.SHA256}}}
		if err := s.validateRetirement(record, refs); err != nil {
			return err
		}
		if err := s.saveRetention(ctx, &w, record); err != nil {
			return err
		}
		if err := s.resumeRetirement(ctx, &record, &w, refs); err != nil {
			return err
		}
		if err := refs.releaseRetired(s, record.Transaction); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) resumeTransactionMaintenanceIfPresent(ctx context.Context, previous *operation, current receipt, currentRaw []byte) error {
	_, err := s.home.EntryKind(s.retentionPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil && !errors.Is(err, safeio.ErrFixedPending) {
		return err
	}
	return s.maintainTransactions(ctx, previous, current, currentRaw)
}

func (s *selected) assessTransactionMaintenance(ctx context.Context, previous *operation, current receipt, currentRaw []byte) (eligible bool, returned error) {
	_, err := s.home.EntryKind(s.retentionPath())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if errors.Is(err, safeio.ErrFixedPending) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	w, err := s.readRetentionWire(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		returned = errors.Join(returned, closeTransferWire(w))
		if returned != nil {
			eligible = false
		}
	}()
	if !w.present {
		return false, ErrRecovery
	}
	var record transactionRetirement
	if strictjson.DecodeBounded(w.raw, &record, retentionMetadataLimit) != nil {
		return false, ErrRecovery
	}
	refs, err := s.transactionReferences(ctx, previous, current, currentRaw)
	if err != nil {
		return false, err
	}
	defer func() {
		returned = errors.Join(returned, refs.close())
		if returned != nil {
			eligible = false
		}
	}()
	if err := s.validateRetirement(record, refs); err != nil {
		return false, err
	}
	if record.RetiredParentID != "" {
		if err := s.checkRetirementParent(ctx, record); err != nil {
			return false, err
		}
	}
	for _, name := range []string{path.Join(s.unitDir, "transactions", record.Transaction), s.retiredPath(record.Transaction)} {
		metadata, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if record.Settled {
			_ = metadata.Close()
			return false, ErrRecovery
		}
		facts, err := metadata.Facts()
		checkErr := metadata.CheckDirectory(ctx, s.home, name)
		closeErr := metadata.Close()
		if err != nil || checkErr != nil || closeErr != nil || facts.NativeID != record.DirectoryID || !privateFactsMatch(facts, "directory", 0700) {
			return false, errors.Join(ErrRecovery, err, checkErr, closeErr)
		}
		if name == s.retiredPath(record.Transaction) {
			if err := s.retirementInventory(ctx, record); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	if record.RetiredParentID == "" {
		return false, errors.Join(ErrRecovery, errUnprovenRetirement)
	}
	if err := s.checkRetirementParent(ctx, record); err != nil {
		return false, err
	}
	return !record.Settled, w.version.Check(ctx, s.home, s.retentionPath())
}

// Retirement reads bind the exact recorded native object to an actual private
// metadata purpose before bytes. Synthetic Windows Perm() is never ACL proof.
func (s *selected) selectRetirementInput(ctx context.Context, name string, expected retiredMetadata) ([]byte, *safeio.InputVersion, error) {
	metadata, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, nil, err
	}
	failMetadata := func(cause error) ([]byte, *safeio.InputVersion, error) {
		return nil, nil, errors.Join(cause, metadata.Close())
	}
	facts, err := metadata.Facts()
	if err != nil || !privateFactsMatch(facts, "file", 0600) || facts.NativeID != expected.NativeID {
		return failMetadata(errors.Join(ErrRecovery, err))
	}
	if err := metadata.Check(ctx, s.home, name); err != nil {
		return failMetadata(err)
	}
	raw, input, err := s.home.SelectInputFromMetadata(ctx, name, maxMetadataBytes, metadata)
	if err != nil {
		return failMetadata(err)
	}
	fail := func(cause error) ([]byte, *safeio.InputVersion, error) {
		return nil, nil, errors.Join(cause, input.Close(), metadata.Close())
	}
	read, err := input.Facts()
	if err != nil || read.NativeID != expected.NativeID || read.SHA256 != expected.SHA256 || digest(raw) != expected.SHA256 {
		return fail(errors.Join(ErrRecovery, err))
	}
	if err := input.Check(ctx, s.home, name); err != nil {
		return fail(err)
	}
	if err := metadata.Check(ctx, s.home, name); err != nil {
		return fail(err)
	}
	if err := metadata.Close(); err != nil {
		return nil, nil, errors.Join(err, input.Close())
	}
	return raw, input, nil
}

// The same retirement envelope records its private namespace parent before any
// directory move/removal. On a late barrier failure, absence alone is not a
// substitute for flushing that original parent. The retained metadata handle
// prevents ID reuse; the actual same-original directory barrier is required
// and every named selection is fenced against that still-live full native ID.
func (s *selected) confirmRetirementParent(ctx context.Context, record *transactionRetirement, w **wire, guard func() error, create, settle bool) (returned error) {
	name := path.Dir(s.retiredPath(record.Transaction))
	if create {
		if err := s.home.EnsureDirectory(ctx, name); err != nil {
			return err
		}
	}
	metadata, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	if err != nil || !privateFactsMatch(facts, "directory", 0700) || record.RetiredParentID != "" && record.RetiredParentID != facts.NativeID {
		return errors.Join(ErrRecovery, err)
	}
	if err := metadata.CheckDirectory(ctx, s.home, name); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if record.RetiredParentID == "" {
		record.RetiredParentID = facts.NativeID
		if err := s.saveRetention(ctx, w, *record); err != nil {
			return err
		}
	}
	if err := metadata.CheckDirectory(ctx, s.home, name); err != nil {
		return err
	}
	directory, err := s.home.OpenDirectory(name)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, directory.Close()) }()
	id, err := safeio.DirectoryIdentity(directory)
	if err != nil || id != record.RetiredParentID {
		return errors.Join(ErrRecovery, err)
	}
	if err := s.home.ConfirmDirectoryDurable(ctx, name, directory); err != nil {
		return err
	}
	if err := metadata.CheckDirectory(ctx, s.home, name); err != nil {
		return err
	}
	if settle && !record.Settled {
		record.Settled = true
		if err := s.saveRetention(ctx, w, *record); err != nil {
			return err
		}
	}
	if err := metadata.CheckDirectory(ctx, s.home, name); err != nil {
		return err
	}
	return guard()
}

// Settled is a readonly phase observation, never ownership or write-side
// durability authority. Explicit writers always reconfirm the original parent
// with the real barrier, even when this hint was already present.
func (s *selected) settleRetirement(ctx context.Context, record *transactionRetirement, w **wire, guard func() error) error {
	return s.confirmRetirementParent(ctx, record, w, guard, false, true)
}

func (s *selected) checkRetirementParent(ctx context.Context, record transactionRetirement) (returned error) {
	if record.RetiredParentID == "" {
		return errors.Join(ErrRecovery, errUnprovenRetirement)
	}
	name := path.Dir(s.retiredPath(record.Transaction))
	metadata, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, metadata.Close()) }()
	facts, err := metadata.Facts()
	if err != nil || !privateFactsMatch(facts, "directory", 0700) || facts.NativeID != record.RetiredParentID {
		return errors.Join(ErrRecovery, err)
	}
	return metadata.CheckDirectory(ctx, s.home, name)
}

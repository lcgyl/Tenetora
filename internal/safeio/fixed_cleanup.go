package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const fixedCleanupRecord = "ordinary-cleanup.json"
const fixedCleanupFormat = "tenetora-go-fixed-cleanup-v1"

type fixedCleanupReceipt struct {
	Format      string           `json:"format"`
	RecordName  string           `json:"record_name"`
	Journal     fixedJournal     `json:"journal"`
	Outcome     FixedOutcome     `json:"outcome"`
	TargetState fixedTargetState `json:"target_state"`
}

func fixedCleanupMarker(recordName string) string { return recordName + ".cleanup.json" }
func (s *Store) validateCleanupReceipt(parent *os.Root, path, name string, r fixedCleanupReceipt) error {
	if generation := r.TargetState.Generation; generation != "" &&
		(r.TargetState.Kind != "regular" || !removalDigest.MatchString(generation)) {
		return ErrFixedConflict
	}
	if !validFixedGenerations(r.Journal) {
		return ErrFixedConflict
	}
	if !platformValidProfile(r.Journal.Proposal.Mode, r.Journal.Proposal.NativeProfile) || r.Journal.PriorPresent && !platformValidProfile(r.Journal.Previous.Mode, r.Journal.Previous.NativeProfile) {
		return ErrFixedConflict
	}
	parentID, e := removalDirectoryID(parent)
	parts, err := components(r.RecordName)
	if e != nil || err != nil || len(parts) != 1 || r.Format != fixedCleanupFormat || r.Journal.Format != fixedFormat || r.Journal.IntentSHA != "" || r.Journal.ParentID != parentID || r.Journal.Target != name || r.Journal.TargetHash != s.fixedTargetHash(path) || r.Outcome.Target != path || r.RecordName != fixedMarker(name) && !strings.HasPrefix(r.RecordName, fixedMarker(name)+".prepare-") {
		return ErrFixedConflict
	}
	o := r.Outcome
	if o.RecoveryRequired || o.RecoveryPath != r.RecordName || !r.Journal.PriorPresent {
		return ErrFixedConflict
	}
	proposal := r.TargetState.Kind == "regular" && r.TargetState.ID == r.Journal.Proposal.ID && r.TargetState.SHA == r.Journal.Proposal.SHA && r.TargetState.Mode == r.Journal.Proposal.Mode && r.TargetState.NativeProfile == r.Journal.Proposal.NativeProfile && (r.Journal.Proposal.Generation == "" || r.TargetState.Generation == r.Journal.Proposal.Generation)
	prior := r.TargetState.Kind == "regular" && r.TargetState.ID == r.Journal.Previous.ID && r.TargetState.SHA == r.Journal.Previous.SHA && r.TargetState.Mode == r.Journal.Previous.Mode && r.TargetState.NativeProfile == r.Journal.Previous.NativeProfile && (r.Journal.Previous.Generation == "" || r.TargetState.Generation == r.Journal.Previous.Generation)
	canonical := r.RecordName == fixedMarker(name)
	switch o.Status {
	case "recovered-committed":
		if !canonical || !o.Committed || !o.Published || !o.Durable || !proposal {
			return ErrFixedConflict
		}
	case "restored-previous":
		if !canonical || o.Committed || o.Published || o.Durable || !prior {
			return ErrFixedConflict
		}
	case "restored-foreign":
		if !canonical || o.Committed || o.Published || o.Durable || prior || proposal || r.TargetState.Kind == "missing" {
			return ErrFixedConflict
		}
	case "aborted-before-capture":
		if o.Committed || o.Published || o.Durable || proposal || r.TargetState.Kind == "missing" {
			return ErrFixedConflict
		}
	default:
		return ErrFixedConflict
	}
	return nil
}
func (s *Store) readCleanupReceipt(parent *os.Root, path, name, recordName string) (fixedCleanupReceipt, []byte, *fixedInput, error) {
	var r fixedCleanupReceipt
	raw, held, err := selectFileVersionAt(context.Background(), parent, fixedCleanupMarker(recordName), 16384)
	if err != nil {
		return r, nil, nil, err
	}
	if held.version.Mode != 0600 || strictjson.DecodeFields(raw, &r, "format", "record_name", "journal", "outcome", "target_state") != nil || r.RecordName != recordName || s.validateCleanupReceipt(parent, path, name, r) != nil {
		held.close()
		return r, nil, nil, ErrFixedConflict
	}
	return r, raw, held, nil
}
func (s *Store) readInternalCleanupReceipt(parent, private *os.Root, path, name, recordName string) (fixedCleanupReceipt, []byte, *fixedInput, error) {
	var r fixedCleanupReceipt
	raw, held, err := selectFileVersionAt(context.Background(), private, fixedCleanupRecord, 16384)
	if err != nil {
		return r, nil, nil, err
	}
	id, e := removalDirectoryID(private)
	if e != nil || held.version.Mode != 0600 || strictjson.DecodeFields(raw, &r, "format", "record_name", "journal", "outcome", "target_state") != nil || r.RecordName != recordName || id != r.Journal.DirectoryID || s.validateCleanupReceipt(parent, path, name, r) != nil {
		held.close()
		return r, nil, nil, ErrFixedConflict
	}
	return r, raw, held, nil
}
func (s *Store) finishOrdinaryFixed(ctx context.Context, parent, private *os.Root, path, name, recordName string, journal fixedJournal, out FixedOutcome, pairs ...*fixedPublicationPair) (result FixedOutcome, returned error) {
	changed := false
	defer func() { returned = retainNamespaceEffects(returned, changed) }()
	var pair *fixedPublicationPair
	if len(pairs) == 1 {
		pair = pairs[0]
	}
	if r, raw, held, e := s.readInternalCleanupReceipt(parent, private, path, name, recordName); e == nil {
		if e = pair.checkReceipt(r); e != nil {
			held.close()
			return out, fixedFailure(out, e)
		}
		return s.resumeOrdinaryCleanup(ctx, parent, path, name, r, raw, held)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return out, fixedFailure(out, e)
	}
	if err := s.fixedProbe("ordinary-before-target-state", parent, name); err != nil {
		return out, fixedFailure(out, err)
	}
	var expected *fixedVersion
	if out.Status == "recovered-committed" {
		expected = &journal.Proposal
	} else if out.Status == "restored-previous" || pair != nil && out.Status == "aborted-before-capture" {
		expected = &journal.Previous
	}
	state, err := observeFixedTargetState(parent, name, expected, true)
	if err != nil {
		return out, fixedFailure(out, err)
	}
	r := fixedCleanupReceipt{fixedCleanupFormat, recordName, journal, out, state}
	if err := pair.checkReceipt(r); err != nil {
		return out, fixedFailure(out, err)
	}
	raw, _ := json.Marshal(r)
	raw = append(raw, '\n')
	if _, e := private.Lstat(fixedCleanupRecord); errors.Is(e, fs.ErrNotExist) {
		if err := fixedWriteFile(private, fixedCleanupRecord, raw); err != nil {
			return out, fixedFailure(out, err)
		}
		changed = true
	} else if e != nil {
		return out, fixedFailure(out, e)
	}
	own, held, err := selectFileVersionAt(ctx, private, fixedCleanupRecord, 16384)
	if err != nil {
		return out, fixedFailure(out, err)
	}
	if held.version.Mode != 0600 || contentDigest(own) != contentDigest(raw) {
		held.close()
		return out, fixedFailure(out, ErrFixedConflict)
	}
	if err = syncDirectory(private); err == nil {
		err = s.fixedProbe("ordinary-internal-receipt", parent, name)
	}
	if err == nil {
		err = namespaceFileVersion(ctx, private, parent, fixedCleanupRecord, fixedCleanupMarker(recordName), held, true)
		if err == nil {
			changed = true
		}
	}
	if errors.Is(err, fs.ErrExist) {
		err = nil
	}
	if err == nil {
		err = held.check(ctx, parent, fixedCleanupMarker(recordName), 16384)
	}
	if err == nil {
		err = syncDirectory(parent)
	}
	if err == nil {
		err = s.fixedProbe("ordinary-cleanup-receipt", parent, name)
	}
	if err != nil {
		held.close()
		return out, fixedFailure(out, err)
	}
	return s.resumeOrdinaryCleanup(ctx, parent, path, name, r, raw, held)
}
func (s *Store) ensureCleanupExternal(ctx context.Context, parent *os.Root, path, name string, r fixedCleanupReceipt, raw []byte, input *fixedInput, observe func()) error {
	external := fixedCleanupMarker(r.RecordName)
	if _, held, e := selectFileVersionAt(ctx, parent, external, 16384); e == nil {
		defer held.close()
		if held.version != input.version {
			return ErrFixedConflict
		}
		return confirmCleanupExternalBinding(parent, r.RecordName, raw, input)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return e
	}
	private, e := fixedOpenRecord(parent, r.RecordName)
	if e != nil {
		return e
	}
	defer private.Close()
	id, e := removalDirectoryID(private)
	if e != nil || id != r.Journal.DirectoryID {
		return ErrFixedConflict
	}
	if e = input.check(ctx, private, fixedCleanupRecord, 16384); e != nil {
		return e
	}
	if e = syncDirectory(private); e != nil {
		return e
	}
	if e = namespaceFileVersion(ctx, private, parent, fixedCleanupRecord, external, input, true); e != nil {
		return e
	}
	observe()
	return confirmCleanupExternalBinding(parent, r.RecordName, raw, input)
}
func confirmCleanupExternalBinding(parent *os.Root, recordName string, expected []byte, input *fixedInput) error {
	check := func() error {
		if input.version.Mode != 0600 || input.version.SHA != contentDigest(expected) {
			return ErrFixedConflict
		}
		return input.check(context.Background(), parent, fixedCleanupMarker(recordName), 16384)
	}
	if e := check(); e != nil {
		return e
	}
	if e := syncDirectory(parent); e != nil {
		return e
	}
	return check()
}
func (s *Store) resumeOrdinaryCleanup(ctx context.Context, parent *os.Root, path, name string, r fixedCleanupReceipt, raw []byte, receiptInput *fixedInput) (result FixedOutcome, returned error) {
	changed := false
	defer func() { returned = retainNamespaceEffects(returned, changed) }()
	defer receiptInput.close()
	out := r.Outcome
	fail := func(e error) (FixedOutcome, error) {
		out.RecoveryRequired = true
		out.RecoveryPath = fixedCleanupMarker(r.RecordName)
		return out, fixedFailure(out, e)
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return fail(err)
	}
	defer func() { returned = errors.Join(returned, closeFence()) }()
	if err = fence(); err != nil {
		return fail(err)
	}
	if s.validateCleanupReceipt(parent, path, name, r) != nil {
		return fail(ErrFixedConflict)
	}
	if err = s.ensureCleanupExternal(ctx, parent, path, name, r, raw, receiptInput, func() { changed = true }); err != nil {
		return fail(err)
	}
	var expectedTarget *fixedVersion
	if r.TargetState.Kind == "regular" {
		expectedTarget = &fixedVersion{ID: r.TargetState.ID, SHA: r.TargetState.SHA, Mode: r.TargetState.Mode, NativeProfile: r.TargetState.NativeProfile, Generation: r.TargetState.Generation}
	}
	current, err := observeFixedTargetState(parent, name, expectedTarget, r.TargetState.Generation != "")
	if err != nil || current != r.TargetState {
		return fail(ErrFixedConflict)
	}
	if _, err = parent.Lstat(r.RecordName); err == nil {
		private, e := fixedOpenRecord(parent, r.RecordName)
		if e != nil {
			return fail(e)
		}
		defer private.Close()
		id, e := removalDirectoryID(private)
		if e != nil || id != r.Journal.DirectoryID {
			return fail(ErrFixedConflict)
		}
		f, e := private.Open(".")
		if e != nil {
			return fail(e)
		}
		entries, e := f.ReadDir(8)
		f.Close()
		if e != nil && !errors.Is(e, io.EOF) {
			return fail(e)
		}
		if len(entries) > 6 {
			return fail(ErrFixedConflict)
		}
		journal, _ := json.Marshal(r.Journal)
		terminal, _ := json.Marshal(struct{ Format, JournalSHA string }{"tenetora-go-fixed-terminal-v1", contentDigest(journal)})
		versions := map[string]*fixedInput{}
		defer func() {
			for _, v := range versions {
				v.close()
			}
		}()
		for _, entry := range entries {
			limit := int64(16384)
			switch entry.Name() {
			case "proposal", "rolled-back-proposal", "previous":
				limit = 64 * 1024 * 1024
			case "journal.json", "committed.json", fixedCleanupRecord:
			default:
				return fail(ErrFixedConflict)
			}
			var actual []byte
			var held *fixedInput
			var e error
			if entry.Name() == "proposal" || entry.Name() == "rolled-back-proposal" {
				_, held, e = selectFileVersionProfile(ctx, private, entry.Name(), limit, r.Journal.Proposal, true, false, false)
			} else if entry.Name() == "previous" {
				_, held, e = selectFileVersionProfile(ctx, private, entry.Name(), limit, r.Journal.Previous, true, false, false)
			} else {
				actual, held, e = selectFileVersionAt(ctx, private, entry.Name(), limit)
			}
			if e != nil {
				return fail(e)
			}
			versions[entry.Name()] = held
			valid := false
			switch entry.Name() {
			case "proposal", "rolled-back-proposal":
				valid = held.version == r.Journal.Proposal
			case "previous":
				valid = held.version == r.Journal.Previous
			case "journal.json":
				valid = held.version.Mode == 0600 && contentDigest(actual) == contentDigest(append(journal, '\n'))
			case "committed.json":
				valid = held.version.Mode == 0600 && contentDigest(actual) == contentDigest(append(terminal, '\n'))
			case fixedCleanupRecord:
				valid = held.version == receiptInput.version && contentDigest(actual) == contentDigest(raw)
			}
			if !valid {
				return fail(ErrFixedConflict)
			}
		}
		for _, slot := range []string{"proposal", "rolled-back-proposal", "previous", "committed.json", "journal.json", fixedCleanupRecord} {
			if err = fence(); err != nil {
				return fail(err)
			}
			held := versions[slot]
			if held == nil {
				if _, e := private.Lstat(slot); errors.Is(e, fs.ErrNotExist) {
					continue
				}
				return fail(ErrFixedConflict)
			}
			if err = removeExactHeldFile(ctx, private, slot, held.retainedInput); err != nil {
				return fail(err)
			}
			changed = true
			if err = s.fixedProbe("ordinary-cleaned:"+slot, parent, name); err != nil {
				return fail(err)
			}
		}
		if err = syncDirectory(private); err != nil {
			return fail(err)
		}
		if err = fence(); err != nil {
			return fail(err)
		}
		if err = removeExactHeldDirectory(ctx, parent, r.RecordName, private); err != nil {
			return fail(err)
		}
		changed = true
		if err = syncDirectory(parent); err != nil {
			return fail(err)
		}
		if err = s.fixedProbe("ordinary-marker-cleaned", parent, name); err != nil {
			return fail(err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}
	if err = fence(); err != nil {
		return fail(err)
	}
	if err = receiptInput.check(ctx, parent, fixedCleanupMarker(r.RecordName), 16384); err != nil {
		return fail(err)
	}
	if err = removeExactHeldFile(ctx, parent, fixedCleanupMarker(r.RecordName), receiptInput.retainedInput); err != nil {
		return fail(err)
	}
	changed = true
	if err = syncDirectory(parent); err != nil {
		return fail(err)
	}
	if err = fence(); err != nil {
		return fail(err)
	}
	out.RecoveryRequired = false
	out.RecoveryPath = ""
	return out, nil
}

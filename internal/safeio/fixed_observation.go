package safeio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"reflect"
	"sort"
	"sync"
)

type fixedObservationKey struct{}
type fixedObservedRecord struct {
	name    string
	entries []fixedObservedEntry
	inputs  []fixedObservedInput
	record  fixedRecoveryRecord
}
type fixedObservedEntry struct {
	name     string
	metadata *MetadataVersion
}
type fixedObservedInput struct {
	name  string
	input *fixedInput
}

// This capability observes one actual ordinary replacement. It never grants
// permission to read a changing target or to repair any publication.
type fixedPublicationObservation struct {
	mu      sync.RWMutex
	active  bool
	issued  context.Context
	store   *Store
	pair    fixedPublicationPair
	parent  *MetadataVersion
	records []fixedObservedRecord
}

func closeFixedObservedRecord(r *fixedRecoveryRecord) error {
	var err error
	if r.private != nil {
		err = r.private.Close()
		r.private = nil
	}
	if r.receiptInput != nil && r.receiptInput.retainedInput != nil {
		err = errors.Join(err, r.receiptInput.retainedInput.Close())
		r.receiptInput = nil
	}
	return err
}
func (o *fixedPublicationObservation) close() error {
	var err error
	for n := range o.records {
		r := &o.records[n]
		for _, input := range r.inputs {
			err = errors.Join(err, input.input.retainedInput.Close())
		}
		err = errors.Join(err, closeFixedObservedRecord(&r.record))
		for _, entry := range r.entries {
			err = errors.Join(err, entry.metadata.Close())
		}
	}
	if o.parent != nil {
		err = errors.Join(err, o.parent.Close())
	}
	return err
}

// runFixedObservationRead borrows only the real shared gate held here. The
// checker context cannot mutate, and nested metadata reads avoid taking the
// same gate a second time. No directory gate escapes this call.
func (s *Store) runFixedObservationRead(ctx context.Context, read func(context.Context) error) (gateReturnedError error) {
	release, err := fixedGate(ctx, s.root, false)
	if err != nil {
		return err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	return runFixedObservationGate(ctx, s.root, read)
}
func runFixedObservationGate(ctx context.Context, root *os.Root, read func(context.Context) error) error {
	id, err := removalDirectoryID(root)
	if err != nil {
		return err
	}
	gate := &heldFixedReadGate{parentID: id, targetIDs: map[string]bool{}}
	gate.active.Store(true)
	defer gate.active.Store(false)
	return runPublicationCheck(ctx, gate, read)
}

// WithFixedPublicationObservation authenticates the actual marker and both
// original versions before allowing directory discovery around that marker.
// The callback is read-only. Its context is revoked before this method returns.
func (s *Store) WithFixedPublicationObservation(ctx context.Context, before, after PublicationProof, observe func(context.Context) error) (returned error) {
	if observe == nil || ctx.Value(fixedObservationKey{}) != nil {
		return ErrChanged
	}
	if err := errors.Join(validatePublication(before, s), validatePublication(after, s)); err != nil {
		return err
	}
	if before.Path != after.Path || before.ParentID != after.ParentID {
		return ErrFixedConflict
	}
	dir, name := splitRelative(before.Path)
	if dir != "" {
		return ErrChanged
	} // Only a flat coordinator slot is observed.
	issued, cancel := context.WithCancel(ctx)
	o := &fixedPublicationObservation{active: true, issued: issued, store: s, pair: fixedPublicationPair{before: before, after: after, targetHash: s.fixedTargetHash(before.Path)}}
	defer func() {
		cancel()
		o.mu.Lock()
		o.active = false
		returned = errors.Join(returned, o.close())
		o.mu.Unlock()
	}()
	if err := s.runFixedObservationRead(ctx, func(readCtx context.Context) error {
		var err error
		o.parent, err = s.SelectMetadata(readCtx, ".", MetadataObserve)
		if err != nil {
			return err
		}
		names, err := fixedRecordNames(readCtx, s.root, name, 17)
		if err != nil {
			return err
		}
		sort.Strings(names)
		if len(names) == 0 {
			return ErrFixedPending
		}
		for _, recordName := range names {
			o.records = append(o.records, fixedObservedRecord{name: recordName})
			entry := &o.records[len(o.records)-1]
			for _, physical := range []string{recordName, fixedCleanupMarker(recordName)} {
				if _, err := s.root.Lstat(physical); errors.Is(err, fs.ErrNotExist) {
					continue
				} else if err != nil {
					return err
				}
				metadata, err := s.SelectMetadata(readCtx, physical, MetadataPrivateOwned)
				if err != nil {
					return err
				}
				entry.entries = append(entry.entries, fixedObservedEntry{physical, metadata})
			}
			if len(entry.entries) == 0 {
				return ErrChanged
			}
			entry.record, err = s.readFixedRecoveryRecord(readCtx, s.root, before.Path, name, recordName, &o.pair)
			if err != nil {
				return err
			}
			if entry.record.exchange != nil {
				return ErrFixedConflict
			}
			if err := o.captureInventory(readCtx, entry); err != nil {
				return err
			}
		}
		return o.checkLocked(readCtx)
	}); err != nil {
		return err
	}
	observed := observe(context.WithValue(issued, fixedObservationKey{}, o))
	return errors.Join(observed, s.runFixedObservationRead(ctx, o.checkLocked))
}

func (o *fixedPublicationObservation) acquire(ctx context.Context, s *Store) (func(), error) {
	o.mu.RLock()
	if !o.active || o.store != s || o.issued.Err() != nil || ctx.Err() != nil {
		o.mu.RUnlock()
		return nil, ErrChanged
	}
	return o.mu.RUnlock, nil
}
func (o *fixedPublicationObservation) allows(name string) bool {
	for _, r := range o.records {
		for _, entry := range r.entries {
			if entry.name == name {
				return true
			}
		}
	}
	return false
}

// Called while the actual parent gate and the observation lifetime are held.
func (o *fixedPublicationObservation) checkLocked(ctx context.Context) (returned error) {
	if !o.active || o.issued.Err() != nil {
		return ErrChanged
	}
	if err := o.parent.CheckDirectory(ctx, o.store, "."); err != nil {
		return err
	}
	_, name := splitRelative(o.pair.before.Path)
	names, err := fixedRecordNames(ctx, o.store.root, name, 17)
	if err != nil {
		return err
	}
	sort.Strings(names)
	if len(names) != len(o.records) {
		return ErrChanged
	}
	for n, entry := range o.records {
		if entry.name != names[n] {
			return ErrChanged
		}
		for _, physical := range entry.entries {
			if err := physical.metadata.Check(ctx, o.store, physical.name); err != nil {
				return err
			}
		}
		for _, input := range entry.inputs {
			if err := input.input.check(ctx, entry.record.private, input.name, 64*1024*1024); err != nil {
				return err
			}
		}
		if err := o.checkReceiptTarget(ctx, entry.record.receipt); err != nil {
			return err
		}
		current, err := o.store.readFixedRecoveryRecord(ctx, o.store.root, o.pair.before.Path, name, entry.name, &o.pair)
		if err != nil {
			return err
		}
		matches := current.exchange == nil && current.journal == entry.record.journal && current.terminal == entry.record.terminal && reflect.DeepEqual(current.receipt, entry.record.receipt) && bytes.Equal(current.raw, entry.record.raw)
		if matches {
			temporary := fixedObservedRecord{name: entry.name, record: current}
			if err := o.captureInventory(ctx, &temporary); err != nil {
				matches = false
				returned = errors.Join(returned, err)
			}
			current = temporary.record
			for _, input := range temporary.inputs {
				returned = errors.Join(returned, input.input.retainedInput.Close())
			}
		}
		closed := closeFixedObservedRecord(&current)
		if !matches || closed != nil || returned != nil {
			return errors.Join(ErrChanged, closed, returned)
		}
	}
	return o.parent.CheckDirectory(ctx, o.store, ".")
}

func (o *fixedPublicationObservation) checkReceiptTarget(ctx context.Context, receipt *fixedCleanupReceipt) error {
	if receipt == nil {
		return nil
	}
	expected := o.pair.before
	if receipt.Outcome.Committed {
		expected = o.pair.after
	}
	_, name := splitRelative(expected.Path)
	return matchFileVersionAt(ctx, o.store.root, name, publicationVersion(expected), 64*1024*1024)
}

// Keep original byte handles for every remaining marker member. A receipt can
// coexist with a partially cleaned directory or be its only physical record.
func (o *fixedPublicationObservation) captureInventory(ctx context.Context, entry *fixedObservedRecord) error {
	r := &entry.record
	if err := o.checkReceiptTarget(ctx, r.receipt); err != nil {
		return err
	}
	if r.private == nil {
		if _, err := o.store.root.Lstat(entry.name); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		private, err := fixedOpenRecord(o.store.root, entry.name)
		if err != nil {
			return err
		}
		r.private = private
	}
	journal := r.journal
	if r.receipt != nil {
		journal = r.receipt.Journal
	}
	id, err := removalDirectoryID(r.private)
	if err != nil || id != journal.DirectoryID {
		return errors.Join(ErrFixedConflict, err)
	}
	listing, err := r.private.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := listing.ReadDir(8)
	closeErr := listing.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 6 {
		return errors.Join(ErrFixedConflict, readErr, closeErr)
	}
	journalRaw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	terminalRaw, err := json.Marshal(struct{ Format, JournalSHA string }{"tenetora-go-fixed-terminal-v1", contentDigest(journalRaw)})
	if err != nil {
		return err
	}
	for _, member := range entries {
		var raw []byte
		var input *fixedInput
		var err error
		switch member.Name() {
		case "proposal", "rolled-back-proposal":
			_, input, err = selectFileVersionProfile(ctx, r.private, member.Name(), 64*1024*1024, journal.Proposal, true, false, false)
		case "previous":
			_, input, err = selectFileVersionProfile(ctx, r.private, member.Name(), 64*1024*1024, journal.Previous, true, false, false)
		case "journal.json", "committed.json", fixedCleanupRecord:
			raw, input, err = selectFileVersionAt(ctx, r.private, member.Name(), 16384)
		default:
			return ErrFixedConflict
		}
		if input != nil {
			entry.inputs = append(entry.inputs, fixedObservedInput{member.Name(), input})
		}
		if err != nil {
			return err
		}
		valid := false
		switch member.Name() {
		case "proposal", "rolled-back-proposal":
			valid = publicationMatchesVersion(o.pair.after, input.version)
		case "previous":
			valid = publicationMatchesVersion(o.pair.before, input.version)
		case "journal.json":
			valid = input.version.Mode == 0600 && bytes.Equal(raw, append(bytes.Clone(journalRaw), '\n'))
		case "committed.json":
			valid = input.version.Mode == 0600 && bytes.Equal(raw, append(bytes.Clone(terminalRaw), '\n'))
		case fixedCleanupRecord:
			valid = r.receipt != nil && input.version.Mode == 0600 && bytes.Equal(raw, r.raw)
		}
		if !valid {
			return ErrFixedConflict
		}
	}
	return nil
}

func fixedDirectoryObservation(ctx context.Context, s *Store) (context.Context, *fixedPublicationObservation, func(), error) {
	o, ok := ctx.Value(fixedObservationKey{}).(*fixedPublicationObservation)
	if !ok {
		return ctx, nil, func() {}, nil
	}
	release, err := o.acquire(ctx, s)
	if err != nil {
		return ctx, nil, nil, err
	}
	readCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(o.issued, cancel)
	if o.issued.Err() != nil {
		cancel()
	}
	return readCtx, o, func() { stop(); cancel(); release() }, nil
}

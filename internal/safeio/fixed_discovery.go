package safeio

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// fixedRecordNames is the common bounded metadata inventory for both recovery
// interfaces. It never guesses a transaction from an absent public filename.
func fixedRecordNames(ctx context.Context, parent *os.Root, target string, limit int) ([]string, error) {
	unique := map[string]bool{}
	marker := fixedMarker(target)
	err := scanDirectoryNames(ctx, parent, func(raw string) error {
		if target != "" {
			if raw != marker && !strings.HasPrefix(raw, marker+".prepare-") && raw != fixedCleanupMarker(marker) &&
				raw != fixedFinalMarker(target) && raw != marker+fixedExchangeTransferSuffix {
				return nil
			}
		}
		if !strings.HasPrefix(raw, fixedPrefix) {
			return nil
		}
		name := strings.TrimSuffix(raw, ".cleanup.json")
		if strings.HasSuffix(raw, ".finalized.json") {
			name = strings.TrimSuffix(raw, ".finalized.json")
		}
		name, transfer := strings.CutSuffix(name, fixedExchangeTransferSuffix)
		stem := strings.SplitN(name, ".prepare-", 2)[0]
		if len(stem) != len(fixedPrefix)+32 {
			return ErrFixedConflict
		}
		if _, e := hex.DecodeString(strings.TrimPrefix(stem, fixedPrefix)); e != nil {
			return ErrFixedConflict
		}
		if name != stem {
			if transfer {
				return ErrFixedConflict
			}
			tail := strings.TrimPrefix(name, stem+".prepare-")
			if len(tail) != 32 {
				return ErrFixedConflict
			}
			if _, e := hex.DecodeString(tail); e != nil {
				return ErrFixedConflict
			}
		}
		if target != "" && stem != marker {
			return nil
		}
		if transfer || strings.HasSuffix(raw, ".finalized.json") {
			unique[raw] = true
		} else {
			unique[name] = true
		}
		if len(unique) > limit {
			return errors.New("fixed recovery pending count exceeds bound")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(unique))
	for name := range unique {
		names = append(names, name)
	}
	sort.Strings(names) // The .transfer record follows the ordinary record and its preparations.
	return names, nil
}
func fixedOpenRecord(parent *os.Root, recordName string) (*os.Root, error) {
	private, err := openInputDirectory(parent, recordName)
	if err != nil {
		return nil, err
	}
	if err := privateDirectoryProfile(private); err != nil {
		private.Close()
		return nil, err
	}
	return private, nil
}

type fixedRecoveryRecord struct {
	exchange     *exchangeRecovery
	private      *os.Root
	journal      fixedJournal
	terminal     bool
	receipt      *fixedCleanupReceipt
	raw          []byte
	receiptInput *fixedInput
}

func (r *fixedRecoveryRecord) close() {
	r.exchange.close()
	if r.private != nil {
		r.private.Close()
	}
	r.receiptInput.close()
}

// readFixedRecoveryRecord uses the same receipt-first source for validation
// and execution. Exact recovery never parses a separate, partial journal.
func (s *Store) readFixedRecoveryRecord(ctx context.Context, parent *os.Root, path, name, recordName string, pair *fixedPublicationPair) (record fixedRecoveryRecord, returned error) {
	defer func() {
		if returned != nil {
			record.close()
		}
	}()
	if strings.HasSuffix(recordName, ".finalized.json") {
		return record, ErrFixedFinalizerRequired
	}
	dir, _ := splitRelative(path)
	exchange, err := s.readFixedExchangeRecord(ctx, parent, dir, recordName)
	if err != nil {
		return record, err
	}
	if exchange != nil {
		record.exchange = exchange
		if pair != nil || exchange.journal.Target != name {
			return record, ErrFixedConflict
		}
		return record, nil
	}
	if r, raw, info, err := s.readCleanupReceipt(parent, path, name, recordName); err == nil {
		record.receipt, record.raw, record.receiptInput = &r, raw, info
		return record, pair.checkReceipt(r)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return record, err
	}
	private, err := fixedOpenRecord(parent, recordName)
	if err != nil {
		return record, err
	}
	record.private = private
	if r, raw, info, e := s.readInternalCleanupReceipt(parent, private, path, name, recordName); e == nil {
		record.receipt, record.raw, record.receiptInput = &r, raw, info
		return record, pair.checkReceipt(r)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return record, e
	}
	journal, terminal, err := s.readFixedJournal(parent, private, path, name)
	if err != nil {
		return record, err
	}
	record.journal, record.terminal = journal, terminal
	if err = pair.check(journal); err != nil {
		return record, err
	}
	if recordName != fixedMarker(name) {
		if terminal {
			return record, ErrFixedConflict
		}
		if _, e := private.Lstat("previous"); !errors.Is(e, fs.ErrNotExist) {
			return record, ErrFixedConflict
		}
	}
	if err = pair.checkState(ctx, parent, private, name, journal); err != nil {
		return record, err
	}
	return record, nil
}

func (s *Store) recoverFixedRecordLocked(ctx context.Context, parent *os.Root, path, name, recordName string, pairs ...*fixedPublicationPair) (FixedOutcome, error) {
	var pair *fixedPublicationPair
	if len(pairs) == 1 {
		pair = pairs[0]
	}
	record, err := s.readFixedRecoveryRecord(ctx, parent, path, name, recordName, pair)
	if err != nil {
		return FixedOutcome{Target: path}, fixedConflict(path, recordName, err)
	}
	defer record.close()
	if record.exchange != nil {
		return s.recoverFixedExchange(ctx, parent, path, record.exchange, true)
	}
	if record.receipt != nil {
		input := record.receiptInput
		record.receiptInput = nil // resume owns and closes the exact input.
		return s.resumeOrdinaryCleanup(ctx, parent, path, name, *record.receipt, record.raw, input)
	}
	return s.recoverFixedJournalLocked(ctx, parent, path, name, record.private, record.journal, record.terminal, recordName, pair)
}

// describeFixedRecord reads the same receipt-first sources as reentry. Journal
// is used only when neither receipt exists; existing receipts are never recast.
func (s *Store) describeFixedRecord(parent *os.Root, parentPath, recordName string) (string, error) {
	exchange, err := s.readFixedExchangeRecord(context.Background(), parent, parentPath, recordName)
	if err != nil {
		return "", err
	}
	if exchange != nil {
		defer exchange.close()
		return exchange.journal.Target, nil
	}
	if strings.HasSuffix(recordName, ".finalized.json") {
		return "", ErrFixedFinalizerRequired
	}
	raw, err := readControlBytesAt(parent, fixedCleanupMarker(recordName), 16384)
	if err == nil {
		var r fixedCleanupReceipt
		if strictjson.DecodeFields(raw, &r, "format", "record_name", "journal", "outcome", "target_state") != nil {
			return "", ErrFixedConflict
		}
		name := r.Journal.Target
		parts, e := components(name)
		if e != nil || len(parts) != 1 {
			return "", ErrFixedConflict
		}
		target := relativeJoin(parentPath, name)
		_, _, held, e := s.readCleanupReceipt(parent, target, name, recordName)
		if e != nil {
			return "", e
		}
		held.close()
		return name, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	private, err := fixedOpenRecord(parent, recordName)
	if err != nil {
		return "", err
	}
	defer private.Close()
	raw, err = readControlBytesAt(private, fixedCleanupRecord, 16384)
	if err == nil {
		var r fixedCleanupReceipt
		if strictjson.DecodeFields(raw, &r, "format", "record_name", "journal", "outcome", "target_state") != nil {
			return "", ErrFixedConflict
		}
		name := r.Journal.Target
		parts, e := components(name)
		if e != nil || len(parts) != 1 {
			return "", ErrFixedConflict
		}
		target := relativeJoin(parentPath, name)
		_, _, held, e := s.readInternalCleanupReceipt(parent, private, target, name, recordName)
		if e != nil {
			return "", e
		}
		held.close()
		return name, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	raw, err = readControlBytesAt(private, "journal.json", 4096)
	if err != nil {
		return "", err
	}
	var header struct {
		Target string `json:"target"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return "", ErrFixedConflict
	}
	parts, e := components(header.Target)
	if e != nil || len(parts) != 1 {
		return "", ErrFixedConflict
	}
	stem := strings.SplitN(recordName, ".prepare-", 2)[0]
	if stem != fixedMarker(header.Target) {
		return "", ErrFixedConflict
	}
	if _, _, e = s.readFixedJournal(parent, private, relativeJoin(parentPath, header.Target), header.Target); e != nil {
		return "", e
	}
	return header.Target, nil
}

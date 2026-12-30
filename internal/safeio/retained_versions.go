package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
)

func fixedTargetVersion(v fixedVersion) fixedTargetState {
	return fixedTargetState{Kind: "regular", ID: v.ID, SHA: v.SHA, Mode: v.Mode, NativeProfile: v.NativeProfile}
}

// The original control writer remains open until its independently held reader
// has matched the original ID, private profile and written bytes.
func writeRetainedDecision(private *os.Root, raw []byte) (selected *fixedInput, returned error) {
	file, err := createPrivateFile(context.Background(), private, retainedRecordName, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			selected.close()
			selected = nil
		}
	}()
	id, err := publicationHandleID(file)
	if err != nil {
		return nil, err
	}
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if err != nil {
		return nil, err
	}
	expected := fixedVersion{ID: id, SHA: contentDigest(raw), Mode: 0600}
	_, held, err := selectExpectedFileVersion(context.Background(), private, retainedRecordName, 16384, expected)
	if err != nil {
		return nil, err
	}
	if held.version != expected {
		held.close()
		return nil, ErrChanged
	}
	return held, nil
}

func closeRetainedSlots(slots map[string]*fixedInput) {
	for _, held := range slots {
		held.close()
	}
}

// Select all remaining evidence before the released-gate domain callback.
// Cleanup uses these original handles; callback-time replacements cannot be
// adopted because they happen to have the same bytes or a familiar filename.
func selectRetainedSlots(ctx context.Context, private *os.Root, record fixedRetainedRecord, decisionRaw []byte, decision *fixedInput) (map[string]*fixedInput, error) {
	journal := record.Journal
	file, err := private.Open(".")
	if err != nil {
		return nil, err
	}
	entries, readErr := file.ReadDir(8)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 6 {
		return nil, errors.Join(ErrFixedConflict, readErr, closeErr)
	}
	jraw, _ := json.Marshal(journal)
	traw, _ := json.Marshal(struct{ Format, JournalSHA string }{"tenetora-go-fixed-terminal-v1", contentDigest(jraw)})
	slots := map[string]*fixedInput{}
	fail := func(err error) (map[string]*fixedInput, error) { closeRetainedSlots(slots); return nil, err }
	for _, entry := range entries {
		var expected *fixedVersion
		var control []byte
		switch entry.Name() {
		case "proposal", "rolled-back-proposal":
			expected = &journal.Proposal
		case "previous":
			if !journal.PriorPresent {
				return fail(ErrFixedConflict)
			}
			expected = &journal.Previous
		case "journal.json":
			control = append(append([]byte{}, jraw...), '\n')
		case "committed.json":
			if record.Decision.Status != "committed" {
				return fail(ErrFixedConflict)
			}
			control = append(append([]byte{}, traw...), '\n')
		case retainedRecordName:
			expected = &decision.version
			control = decisionRaw
		default:
			return fail(ErrFixedConflict)
		}
		var raw []byte
		var held *fixedInput
		if expected != nil {
			raw, held, err = selectExpectedFileVersion(ctx, private, entry.Name(), 64*1024*1024, *expected)
		} else {
			raw, held, err = selectFileVersionAt(ctx, private, entry.Name(), 16384)
		}
		if err != nil {
			return fail(err)
		}
		slots[entry.Name()] = held
		if expected != nil && held.version != *expected || control != nil && (held.version.Mode != 0600 || contentDigest(raw) != contentDigest(control)) {
			return fail(ErrChanged)
		}
	}
	return slots, nil
}

func checkRetainedSlots(ctx context.Context, private *os.Root, slots map[string]*fixedInput) error {
	file, err := private.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(8)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 6 {
		return errors.Join(ErrChanged, readErr, closeErr)
	}
	for _, entry := range entries {
		if slots[entry.Name()] == nil {
			return ErrChanged
		}
	}
	for _, slot := range []string{"proposal", "rolled-back-proposal", "previous", "committed.json", "journal.json", retainedRecordName} {
		held := slots[slot]
		if held == nil {
			if _, err := private.Lstat(slot); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return ErrChanged
		}
		if err := held.check(ctx, private, slot, 64*1024*1024); err != nil {
			return err
		}
	}
	return nil
}

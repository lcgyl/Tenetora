package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

var ErrFixedFinalizerRequired = errors.New("retained filesystem decision requires its domain finalizer")

type fixedIntentKey struct{}

func fixedIntent(ctx context.Context) string {
	value, _ := ctx.Value(fixedIntentKey{}).(string)
	return value
}

type FixedDecision struct {
	IntentSHA    string       `json:"intent_sha256"`
	Target       string       `json:"target"`
	PriorPresent bool         `json:"prior_present"`
	PriorSHA     string       `json:"prior_sha256"`
	ProposalSHA  string       `json:"proposal_sha256"`
	Status       string       `json:"status"`
	DecisionSHA  string       `json:"decision_sha256"`
	Outcome      FixedOutcome `json:"outcome"`
}
type fixedTargetState struct {
	Kind          string `json:"kind"`
	ID            string `json:"id"`
	SHA           string `json:"sha256"`
	Mode          uint32 `json:"mode"`
	NativeProfile string `json:"native_profile,omitempty"`
	Generation    string `json:"generation,omitempty"`
}
type fixedRetainedRecord struct {
	Format      string           `json:"format"`
	Journal     fixedJournal     `json:"journal"`
	Decision    FixedDecision    `json:"decision"`
	TargetState fixedTargetState `json:"target_state"`
}

const retainedRecordName = "retained-decision.json"
const retainedRecordFormat = "tenetora-go-retained-fs-decision-v1"

func fixedFinalMarker(name string) string { return fixedMarker(name) + ".finalized.json" }
func targetFixedState(parent *os.Root, name string) (fixedTargetState, error) {
	return targetFixedStateVersion(parent, name, nil)
}

func targetFixedStateVersion(parent *os.Root, name string, expected *fixedVersion) (fixedTargetState, error) {
	return observeFixedTargetState(parent, name, expected, false)
}

func observeFixedTargetState(parent *os.Root, name string, expected *fixedVersion, captureGeneration bool) (fixedTargetState, error) {
	info, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return fixedTargetState{Kind: "missing"}, nil
	}
	if err != nil {
		return fixedTargetState{}, err
	}
	if info.Mode().IsRegular() {
		var held *fixedInput
		var e error
		if expected != nil {
			_, held, e = selectFileVersionProfile(context.Background(), parent, name, 64*1024*1024, *expected, true, false, false)
		} else {
			_, held, e = selectFileVersionProfile(context.Background(), parent, name, 64*1024*1024, fixedVersion{}, false, true, false)
		}
		if e != nil {
			return fixedTargetState{}, e
		}
		defer held.close()
		state := fixedTargetVersion(held.version)
		if captureGeneration {
			state.Generation = held.version.Generation
			if state.Generation == "" {
				state.Generation, e = retainedFileGeneration(held.file)
				if e != nil {
					return fixedTargetState{}, e
				}
			}
		}
		return state, nil
	}
	if info.IsDir() {
		root, e := openInputDirectory(parent, name)
		if e != nil {
			return fixedTargetState{}, e
		}
		defer root.Close()
		id, e := removalDirectoryID(root)
		return fixedTargetState{Kind: "directory", ID: id, Mode: uint32(info.Mode())}, e
	}
	if info.Mode()&os.ModeSymlink != 0 {
		id, e := publicationFileID(info)
		if e != nil {
			return fixedTargetState{}, e
		}
		target, e := parent.Readlink(name)
		return fixedTargetState{Kind: "symlink", ID: id, Mode: uint32(info.Mode()), SHA: contentDigest([]byte(target))}, e
	}
	return fixedTargetState{}, ErrFixedConflict
}
func decisionSHA(journal fixedJournal, status string, target fixedTargetState) string {
	raw, _ := json.Marshal(struct {
		Journal fixedJournal     `json:"journal"`
		Status  string           `json:"status"`
		Target  fixedTargetState `json:"target"`
	}{journal, status, target})
	return contentDigest(raw)
}
func (s *Store) validateRetainedRecord(parent *os.Root, path, name, intent string, record fixedRetainedRecord) error {
	j, d := record.Journal, record.Decision
	if !validFixedGenerations(j) {
		return ErrFixedConflict
	}
	parentID, err := removalDirectoryID(parent)
	if err != nil || record.Format != retainedRecordFormat || j.Format != fixedFormat || j.ParentID != parentID || j.Target != name || j.TargetHash != s.fixedTargetHash(path) || j.IntentSHA != intent || !removalDigest.MatchString(intent) || d.IntentSHA != intent || d.Target != path || d.PriorPresent != j.PriorPresent || d.ProposalSHA != j.Proposal.SHA || d.Status != "committed" && d.Status != "aborted" || d.DecisionSHA != decisionSHA(j, d.Status, record.TargetState) || d.Outcome.Committed != (d.Status == "committed") {
		return ErrFixedConflict
	}
	// Resolved retained records are produced only after physical namespace
	// sync, and remain pending until durable domain finalization. Early
	// exclusive-link typed errors may be Durable=false; they are not records.
	o := d.Outcome
	if !o.Durable || !o.RecoveryRequired || o.Target != path || o.Status != "domain-finalization-required" || o.RecoveryPath != fixedMarker(name) || o.Published != o.Committed {
		return ErrFixedConflict
	}
	prior := ""
	if j.PriorPresent {
		prior = j.Previous.SHA
	}
	if d.PriorSHA != prior {
		return ErrFixedConflict
	}
	if d.Status == "committed" && record.TargetState != fixedTargetVersion(j.Proposal) || d.Status == "aborted" && j.PriorPresent && record.TargetState != fixedTargetVersion(j.Previous) || d.Status == "aborted" && !j.PriorPresent && record.TargetState != (fixedTargetState{Kind: "missing"}) {
		return ErrFixedConflict
	}
	return nil
}
func (s *Store) readRetainedRecord(parent, private *os.Root, path, name, intent string) (fixedRetainedRecord, []byte, *fixedInput, error) {
	var record fixedRetainedRecord
	raw, held, err := selectFileVersionAt(context.Background(), private, retainedRecordName, 16384)
	if err != nil {
		return record, nil, nil, err
	}
	if held.version.Mode != 0600 || strictjson.DecodeFields(raw, &record, "format", "journal", "decision", "target_state") != nil || s.validateRetainedRecord(parent, path, name, intent, record) != nil {
		held.close()
		return record, nil, nil, ErrFixedConflict
	}
	return record, raw, held, nil
}
func (s *Store) PublishFixedRetained(ctx context.Context, path, intentSHA, priorDigest string, priorPresent bool, content []byte) (out FixedOutcome, returned error) {
	defer func() { out, returned = projectFixedGateOutcome(out, returned) }()
	if err := operationSupported(ctx, retainedPublicationOperation, 0600); err != nil {
		return out, err
	}
	out = FixedOutcome{Status: "not-published", Target: path}
	known := FixedOutcome{Target: path}
	defer retainFixedReturnFacts(&out, &returned, &known)
	if !removalDigest.MatchString(intentSHA) || priorPresent && !removalDigest.MatchString(priorDigest) || !priorPresent && priorDigest != "" || len(content) > 64*1024*1024 {
		return out, errors.New("invalid retained publication binding")
	}
	bound := context.WithValue(ctx, fixedIntentKey{}, intentSHA)
	check := func(parent *os.Root, name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !priorPresent {
			if _, err := parent.Lstat(name); errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return ErrChanged
		}
		return ErrChanged // Present input uses its original typed fence below.
	}
	var err error
	if priorPresent {
		raw, original, e := s.SelectInput(ctx, path, 64*1024*1024, internalReadPurpose())
		if e != nil {
			return out, e
		}
		defer original.Close()
		if contentDigest(raw) != priorDigest {
			return out, ErrChanged
		}
		err = s.ReplaceInput(bound, path, priorDigest, 0600, original, content, 0600, 64*1024*1024)
	} else {
		err = s.writeModeAuthorizedContext(bound, path, content, nil, true, check, 0600, nil, true)
	}
	if value, ok := FixedOutcomeFromError(err); ok {
		return value, err
	}
	if err != nil {
		return out, err
	}
	// The physical writer's nil return follows its authenticated terminal and
	// sync. Metadata reads below cannot erase that already observed success.
	known = FixedOutcome{Status: "domain-finalization-required", Target: path, Published: true, Committed: true, Durable: true, RecoveryRequired: true}
	parent, name, e := s.parent(path, false)
	if e != nil {
		return out, e
	}
	defer parent.Close()
	release, e := fixedGate(ctx, parent, true)
	if e != nil {
		return out, e
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	private, e := parent.OpenRoot(fixedMarker(name))
	if e != nil {
		return out, e
	}
	defer private.Close()
	j, terminal, e := s.readFixedJournal(parent, private, path, name)
	if e != nil || j.IntentSHA != intentSHA {
		return out, ErrFixedConflict
	}
	out.Status = "domain-finalization-required"
	out.RecoveryRequired = true
	out.RecoveryPath = relativeJoin(func() string { p, _ := splitRelative(path); return p }(), fixedMarker(name))
	out.Published = fixedMatches(parent, name, j.Proposal)
	out.Committed = terminal || !j.PriorPresent && out.Published
	out.Durable = terminal
	return out, nil
}

// resolveRetainedLocked records only a physical committed/aborted decision. It
// does not append business history, adopt a candidate or clear retained data.
func (s *Store) resolveRetainedLocked(ctx context.Context, parent, private *os.Root, path, name, intent string, journal fixedJournal, terminal bool) (record fixedRetainedRecord, resultRaw []byte, decisionInput *fixedInput, returned error) {
	out := FixedOutcome{Status: "domain-finalization-required", Target: path, RecoveryRequired: true, RecoveryPath: fixedMarker(name)}
	if terminal {
		out.Published = true
		out.Committed = true
	}
	defer func() { record.Decision.Outcome = stickyFixedOutcome(record.Decision.Outcome, out) }()
	if prior, raw, held, err := s.readRetainedRecord(parent, private, path, name, intent); err == nil {
		if prior.Journal != journal || terminal && prior.Decision.Status != "committed" {
			held.close()
			return fixedRetainedRecord{Format: retainedRecordFormat, Journal: journal}, nil, nil, ErrFixedConflict
		}
		return prior, raw, held, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fixedRetainedRecord{Format: retainedRecordFormat, Journal: journal}, nil, nil, err
	}
	record = fixedRetainedRecord{Format: retainedRecordFormat, Journal: journal}
	if err := ctx.Err(); err != nil {
		return record, nil, nil, err
	}
	_, publicErr := parent.Lstat(name)
	present := publicErr == nil
	_, previousErr := private.Lstat("previous")
	previous := previousErr == nil
	if publicErr != nil && !errors.Is(publicErr, fs.ErrNotExist) || previousErr != nil && !errors.Is(previousErr, fs.ErrNotExist) || previous && !journal.PriorPresent {
		return record, nil, nil, ErrFixedConflict
	}
	committed := terminal || !journal.PriorPresent && present && fixedMatches(parent, name, journal.Proposal)
	if committed {
		out.Published, out.Committed = true, true
	}
	// Validate and retain the exact recorded Before before retiring any public
	// proposal. A same-byte foreign inode/profile is not an abort candidate.
	var before *fixedInput
	if previous {
		_, selected, err := selectExpectedFileVersion(ctx, private, "previous", 64*1024*1024, journal.Previous)
		if err != nil || selected.version != journal.Previous {
			selected.close()
			return record, nil, nil, errors.Join(ErrChanged, err)
		}
		before = selected
		defer before.close()
	}
	if committed {
		if !present || !fixedMatches(parent, name, journal.Proposal) || journal.PriorPresent && before == nil {
			return record, nil, nil, ErrFixedConflict
		}
		if terminal {
			if err := s.confirmFixedTerminal(parent, private, journal); err != nil {
				return record, nil, nil, err
			}
			out.Durable = true
		}
	} else if journal.PriorPresent {
		if before != nil {
			if present {
				_, proposal, err := selectExpectedFileVersion(ctx, parent, name, 64*1024*1024, journal.Proposal)
				if err != nil || proposal.version != journal.Proposal {
					proposal.close()
					return record, nil, nil, errors.Join(ErrChanged, err)
				}
				defer proposal.close()
				if err := before.check(ctx, private, "previous", 64*1024*1024); err != nil {
					return record, nil, nil, err
				}
				if err := namespaceFileVersion(ctx, parent, private, name, "rolled-back-proposal", proposal, false); err != nil {
					return record, nil, nil, err
				}
			}
			if err := namespaceFileVersion(ctx, private, parent, "previous", name, before, false); err != nil {
				return record, nil, nil, err
			}
		} else if !present || !fixedMatches(parent, name, journal.Previous) {
			return record, nil, nil, ErrFixedConflict
		}
	} else if present {
		return record, nil, nil, ErrFixedConflict
	}
	if err := syncDirectory(parent); err != nil {
		return record, nil, nil, err
	}
	out.Durable = true
	var expected *fixedVersion
	if committed {
		expected = &journal.Proposal
	} else if journal.PriorPresent {
		expected = &journal.Previous
	}
	state, err := targetFixedStateVersion(parent, name, expected)
	if err != nil || expected != nil && state != fixedTargetVersion(*expected) || expected == nil && state.Kind != "missing" {
		return record, nil, nil, errors.Join(ErrChanged, err)
	}
	status, prior := "aborted", ""
	if committed {
		status = "committed"
	}
	if journal.PriorPresent {
		prior = journal.Previous.SHA
	}
	record.TargetState = state
	record.Decision = FixedDecision{IntentSHA: intent, Target: path, PriorPresent: journal.PriorPresent, PriorSHA: prior, ProposalSHA: journal.Proposal.SHA, Status: status, DecisionSHA: decisionSHA(journal, status, state), Outcome: out}
	raw, _ := json.Marshal(record)
	raw = append(raw, '\n')
	held, err := writeRetainedDecision(private, raw)
	if err != nil {
		return record, nil, nil, err
	}
	if err = syncDirectory(private); err != nil {
		held.close()
		return record, nil, nil, err
	}
	return record, raw, held, nil
}
func (s *Store) openRetainedLocked(parent *os.Root, path, name, intent string) (*os.Root, fixedJournal, bool, error) {
	var zero fixedJournal
	named, err := parent.Lstat(fixedMarker(name))
	if err != nil {
		return nil, zero, false, err
	}
	if !named.IsDir() || redirected(named) {
		return nil, zero, false, ErrFixedConflict
	}
	private, err := fixedOpenRecord(parent, fixedMarker(name))
	if err != nil {
		return nil, zero, false, err
	}
	opened, err := private.Stat(".")
	if err != nil || !os.SameFile(named, opened) {
		private.Close()
		return nil, zero, false, ErrFixedConflict
	}
	journal, terminal, err := s.readFixedJournal(parent, private, path, name)
	if err != nil || journal.IntentSHA != intent {
		private.Close()
		return nil, zero, false, ErrFixedConflict
	}
	return private, journal, terminal, nil
}

// FinalizeFixedRetained invokes the trusted domain helper only while the parent
// gate is released. Returning nil from callback means an exact original raw
// terminal ledger fact was authenticated AND confirmed durable by that helper.
func (s *Store) FinalizeFixedRetained(ctx context.Context, path, intentSHA string, callback func(FixedDecision) error) (out FixedOutcome, returned error) {
	defer func() { out, returned = projectFixedGateOutcome(out, returned) }()
	if err := operationSupported(ctx, retainedPublicationOperation, 0600); err != nil {
		return out, err
	}
	out = FixedOutcome{Status: "not-needed", Target: path}
	known := FixedOutcome{Target: path}
	defer retainFixedReturnFacts(&out, &returned, &known)
	if callback == nil || !removalDigest.MatchString(intentSHA) {
		return out, errors.New("retained finalization requires an intent binding and durable domain callback")
	}
	parent, name, err := s.parent(path, false)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer parent.Close()
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return out, err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	if err = s.fixedProbe("finalizer-selected", parent, name); err != nil {
		return out, err
	}
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return out, err
	}
	defer func() {
		if release != nil {
			returned = mergeCompletion(returned, release())
		}
	}()
	if err = fence(); err != nil {
		return out, fixedFailure(out, err)
	}
	private, journal, terminal, openErr := s.openRetainedLocked(parent, path, name, intentSHA)
	if errors.Is(openErr, fs.ErrNotExist) {
		if found, e := s.promoteRetainedPreparationLocked(ctx, parent, path, name, intentSHA); e != nil {
			return out, fixedConflict(path, fixedMarker(name), e)
		} else if found {
			private, journal, terminal, openErr = s.openRetainedLocked(parent, path, name, intentSHA)
		}
	}
	var record fixedRetainedRecord
	var raw []byte
	var decision *fixedInput
	receiptOnly := openErr != nil
	if receiptOnly {
		receipt, held, e := selectFileVersionAt(ctx, parent, fixedFinalMarker(name), 16384)
		if errors.Is(e, fs.ErrNotExist) {
			if !errors.Is(openErr, fs.ErrNotExist) {
				return out, fixedConflict(path, fixedMarker(name), openErr)
			}
			return out, nil
		}
		if e != nil {
			return out, fixedConflict(path, fixedFinalMarker(name), e)
		}
		decision = held
		if held.version.Mode != 0600 || strictjson.DecodeFields(receipt, &record, "format", "journal", "decision", "target_state") != nil || s.validateRetainedRecord(parent, path, name, intentSHA, record) != nil {
			decision.close()
			return out, fixedConflict(path, fixedFinalMarker(name), ErrFixedConflict)
		}
		raw = receipt
		if remaining, e := fixedOpenRecord(parent, fixedMarker(name)); e == nil {
			private = remaining
		} else if !errors.Is(e, fs.ErrNotExist) {
			decision.close()
			return out, fixedConflict(path, fixedMarker(name), e)
		}
	} else {
		record, raw, decision, err = s.resolveRetainedLocked(ctx, parent, private, path, name, intentSHA, journal, terminal)
		known = stickyFixedOutcome(known, record.Decision.Outcome)
		if err != nil {
			private.Close()
			decision.close()
			if record.Decision.Outcome.Committed {
				return record.Decision.Outcome, fixedFailure(record.Decision.Outcome, err)
			}
			return out, fixedConflict(path, fixedMarker(name), err)
		}
	}
	defer decision.close()
	if private != nil {
		defer private.Close()
	}
	known = stickyFixedOutcome(known, record.Decision.Outcome)
	out = record.Decision.Outcome
	var slots map[string]*fixedInput
	if private != nil {
		id, e := removalDirectoryID(private)
		if e != nil || id != record.Journal.DirectoryID {
			return out, fixedFailure(out, errors.Join(ErrChanged, e))
		}
		slots, err = selectRetainedSlots(ctx, private, record, raw, decision)
		if err != nil {
			return out, fixedFailure(out, err)
		}
		defer closeRetainedSlots(slots)
	}
	// Cleanup retires source slots in phases. Keep the original expected
	// physical target fence independent of those slots until the last receipt
	// is removed; historical Committed/Durable facts are not a current-name proof.
	settlementFence := func() error {
		if err := fence(); err != nil {
			return err
		}
		var expected *fixedVersion
		if record.TargetState.Kind == "regular" {
			expected = &fixedVersion{ID: record.TargetState.ID, SHA: record.TargetState.SHA, Mode: record.TargetState.Mode, NativeProfile: record.TargetState.NativeProfile}
			if record.Decision.Status == "aborted" {
				expected.Generation = record.Journal.Previous.Generation
			} else {
				expected.Generation = record.Journal.Proposal.Generation
			}
		}
		current, e := targetFixedStateVersion(parent, name, expected)
		if e != nil || current != record.TargetState {
			return errors.Join(ErrFixedConflict, e)
		}
		return nil
	}
	check := func() error {
		if err := settlementFence(); err != nil {
			return err
		}
		if private != nil {
			if e := checkCreatedDirectory(parent, fixedMarker(name), private); e != nil {
				return e
			}
			if e := privateDirectoryProfile(private); e != nil {
				return e
			}
			if e := checkRetainedSlots(ctx, private, slots); e != nil {
				return e
			}
		} else if _, e := parent.Lstat(fixedMarker(name)); !errors.Is(e, fs.ErrNotExist) {
			return ErrChanged
		}
		if receiptOnly {
			return decision.check(ctx, parent, fixedFinalMarker(name), 16384)
		}
		return decision.check(ctx, private, retainedRecordName, 16384)
	}
	if err = check(); err != nil {
		return out, fixedFailure(out, err)
	}
	releaseErr := release()
	release = nil
	if releaseErr != nil {
		return out, releaseErr
	}
	if err = s.fixedProbe("before-finalizer", parent, name); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = check(); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = callback(record.Decision); err != nil {
		return out, fixedFailure(out, errors.Join(err, fence()))
	}
	if err = s.fixedProbe("after-finalizer", parent, name); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = fence(); err != nil {
		return out, fixedFailure(out, err)
	}
	release, err = fixedGate(ctx, parent, true)
	if err != nil {
		return out, fixedFailure(out, err)
	}
	if err = s.fixedProbe("finalizer-reacquired", parent, name); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = check(); err != nil {
		return out, fixedFailure(out, err)
	}
	if !receiptOnly {
		if err = namespaceFileVersion(ctx, private, parent, retainedRecordName, fixedFinalMarker(name), decision, true); err != nil && !errors.Is(err, fs.ErrExist) {
			return out, fixedFailure(out, err)
		}
		if err = decision.check(ctx, parent, fixedFinalMarker(name), 16384); err != nil {
			return out, fixedFailure(out, err)
		}
		if err = syncDirectory(parent); err != nil {
			return out, fixedFailure(out, err)
		}
		if err = s.fixedProbe("finalized-receipt", parent, name); err != nil {
			return out, fixedFailure(out, err)
		}
	}
	if private != nil {
		if err = s.cleanRetainedPrivate(ctx, parent, private, name, slots, settlementFence); err != nil {
			return out, fixedFailure(out, err)
		}
	}
	if err = s.fixedProbe("pending-cleaned", parent, name); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = settlementFence(); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = removeExactHeldFile(ctx, parent, fixedFinalMarker(name), decision.retainedInput); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = syncDirectory(parent); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = fence(); err != nil {
		return out, fixedFailure(out, err)
	}
	out.Status, out.RecoveryRequired, out.RecoveryPath = "finalized", false, ""
	return out, nil
}

func (s *Store) cleanRetainedPrivate(ctx context.Context, parent, private *os.Root, name string, slots map[string]*fixedInput, fence func() error) error {
	if err := fence(); err != nil {
		return err
	}
	if err := checkRetainedSlots(ctx, private, slots); err != nil {
		return err
	}
	for _, slot := range []string{"proposal", "rolled-back-proposal", "previous", "committed.json", "journal.json"} {
		if err := fence(); err != nil {
			return err
		}
		if held := slots[slot]; held != nil {
			if err := removeExactHeldFile(ctx, private, slot, held.retainedInput); err != nil {
				return err
			}
		}
	}
	if err := s.fixedProbe("retained-slots-cleaned", parent, name); err != nil {
		return err
	}
	if err := fence(); err != nil {
		return err
	}
	if held := slots[retainedRecordName]; held != nil {
		if err := removeExactHeldFile(ctx, private, retainedRecordName, held.retainedInput); err != nil {
			return err
		}
	}
	if err := syncDirectory(private); err != nil {
		return err
	}
	if err := s.fixedProbe("retained-record-cleaned", parent, name); err != nil {
		return err
	}
	if err := fence(); err != nil {
		return err
	}
	if err := removeExactHeldDirectory(ctx, parent, fixedMarker(name), private); err != nil {
		return err
	}
	return syncDirectory(parent)
}

func (s *Store) promoteRetainedPreparationLocked(ctx context.Context, parent *os.Root, path, name, intent string) (bool, error) {
	prefix := fixedMarker(name) + ".prepare-"
	found := ""
	var selected *os.Root
	defer func() {
		if selected != nil {
			selected.Close()
		}
	}()
	err := scanDirectoryNames(ctx, parent, func(entry string) error {
		if len(entry) <= len(prefix) || !strings.HasPrefix(entry, prefix) {
			return nil
		}
		if found != "" {
			return ErrFixedConflict
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		named, e := parent.Lstat(entry)
		if e != nil || !named.IsDir() || redirected(named) {
			return ErrFixedConflict
		}
		private, e := fixedOpenRecord(parent, entry)
		if e != nil {
			return e
		}
		j, terminal, e := s.readFixedJournal(parent, private, path, name)
		if e != nil || terminal || j.IntentSHA != intent {
			private.Close()
			return ErrFixedConflict
		}
		found = entry
		selected = private
		return nil
	})
	if err != nil {
		return false, err
	}
	if found == "" {
		return false, nil
	}
	if err := moveDirectoryVersion(ctx, parent, parent, found, fixedMarker(name), selected); err != nil {
		return false, err
	}
	return true, syncDirectory(parent)
}

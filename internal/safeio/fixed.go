package safeio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

var ErrFixedPending = errors.New("fixed publication pending; explicit mutating recovery required")
var ErrFixedConflict = errors.New("fixed publication conflict; all versions retained")
var ErrFixedBusy = errors.New("fixed publication parent gate is busy")

type FixedOutcome struct {
	// Committed means the protocol terminal is effective and ordinary recovery
	// will not roll it back. Durable separately records fsync confirmation.
	// Exclusive Link is terminal immediately; replacement requires its terminal.
	Committed        bool   `json:"committed"`
	Status           string `json:"status"`
	Published        bool   `json:"published"`
	Durable          bool   `json:"durable"`
	RecoveryRequired bool   `json:"recovery_required"`
	Target           string `json:"target"`
	RecoveryPath     string `json:"recovery_path"`
}
type FixedError struct {
	Outcome FixedOutcome
	Cause   error
}

func (e *FixedError) Error() string { return e.Outcome.Status + ": " + e.Cause.Error() }
func (e *FixedError) Unwrap() error {
	if e.Outcome.RecoveryRequired && errors.Is(e.Cause, fs.ErrNotExist) {
		return ErrFixedPending
	}
	return e.Cause
}

type fixedVersion struct {
	ID            string `json:"id"`
	SHA           string `json:"sha256"`
	Mode          uint32 `json:"mode"`
	NativeProfile string `json:"native_profile,omitempty"`
	Generation    string `json:"generation,omitempty"`
}
type fixedInput struct {
	version fixedVersion
	*retainedInput
}

func (i *fixedInput) close() {
	if i != nil && i.retainedInput != nil {
		i.retainedInput.Close()
	}
}

type fixedJournal struct {
	IntentSHA    string       `json:"intent_sha256"`
	PriorPresent bool         `json:"prior_present"`
	Format       string       `json:"format"`
	ParentID     string       `json:"parent_id"`
	DirectoryID  string       `json:"directory_id"`
	Target       string       `json:"target"`
	TargetHash   string       `json:"target_hash"`
	Previous     fixedVersion `json:"previous"`
	Proposal     fixedVersion `json:"proposal"`
}

const fixedFormat = "tenetora-go-fixed-publication-v2"
const fixedPrefix = ".tenetora-fixed-"

// fixedProbe is an in-process same-package verification seam; ordinary
// production stores leave it nil. There is no environment or CLI trigger.
func (s *Store) fixedProbe(stage string, parent *os.Root, name string) error {
	if s.fixedTransition != nil {
		return s.fixedTransition(stage, parent, name)
	}
	return nil
}
func fixedMarker(name string) string {
	sum := sha256.Sum256([]byte(name))
	return fixedPrefix + hex.EncodeToString(sum[:16])
}
func fixedGuard(parent *os.Root, name string) error {
	for _, record := range []string{fixedMarker(name), fixedFinalMarker(name), fixedCleanupMarker(fixedMarker(name))} {
		if _, err := parent.Lstat(record); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return ErrFixedPending
	}
	return nil
}
func fixedReadGate(parent *os.Root, name string) (func() error, error) {
	return fixedReadGateContext(context.Background(), parent, name)
}
func fixedReadGateContext(ctx context.Context, parent *os.Root, name string) (func() error, error) {
	return fixedReadGateIdentity(ctx, parent, name, "")
}

func fixedReadGateIdentity(ctx context.Context, parent *os.Root, name, originalID string) (func() error, error) {
	if err := publicationReadIdentity(ctx, parent, name, originalID); err != nil {
		return nil, err
	}
	release, err := fixedGate(ctx, parent, false)
	if err != nil {
		return nil, err
	}
	if err = checkFixedReadGuard(parent, name); err != nil {
		return nil, mergeCompletion(err, release())
	}
	return release, nil
}

func checkFixedReadGuard(parent *os.Root, name string) error {
	if err := fixedGuard(parent, name); err != nil {
		return &FixedError{FixedOutcome{Status: "pending", Target: name, RecoveryPath: fixedMarker(name), RecoveryRequired: true}, err}
	}
	return nil
}

func fixedDirectoryGuard(directory *os.Root) error {
	file, err := directory.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	for count := 0; ; {
		entries, e := file.ReadDir(128)
		for _, entry := range entries {
			count++
			if count > 10000 {
				return errors.New("fixed pending scan exceeds directory bound")
			}
			if fixedDirectoryMarkerName(entry.Name()) {
				return ErrFixedPending
			}
		}
		if errors.Is(e, io.EOF) {
			return nil
		}
		if e != nil {
			return e
		}
	}
}

func fixedDirectoryMarkerName(name string) bool {
	return strings.HasPrefix(name, fixedPrefix) &&
		(len(name) == len(fixedPrefix)+32 ||
			len(name) == len(fixedPrefix)+32+len(".finalized.json") && strings.HasSuffix(name, ".finalized.json") ||
			strings.HasSuffix(name, ".cleanup.json"))
}
func fixedSelect(parent *os.Root, name string) (*fixedInput, error) {
	_, selected, err := selectFileVersionProfile(context.Background(), parent, name, 64*1024*1024, fixedVersion{}, false, false, false)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrChanged) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return selected, nil
}
func fixedMatches(root *os.Root, name string, version fixedVersion) bool {
	return matchFileVersionAt(context.Background(), root, name, version, 64*1024*1024) == nil
}
func fixedWriteFile(root *os.Root, name string, content []byte) error {
	return fixedWriteFileWithHook(root, name, content, nil)
}

func fixedWriteFileWithHook(root *os.Root, name string, content []byte, afterCreate func(*os.File) error) (returned error) {
	// Control records keep the existing no-context signature: settlement after
	// an earlier publication must not be newly interrupted by a request context.
	file, err := createPrivateFile(context.Background(), root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	defer func() { returned = retainNamespaceEffects(returned, true) }()
	if afterCreate != nil {
		if err := afterCreate(file); err != nil {
			return errors.Join(err, file.Close())
		}
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
func (s *Store) fixedTargetHash(path string) string {
	return contentDigest([]byte(filepath.Join(s.path, filepath.FromSlash(path))))
}
func fixedFailure(out FixedOutcome, cause error) error {
	out.RecoveryRequired = true
	return &FixedError{out, cause}
}
func (s *Store) publishFixed(ctx context.Context, parent *os.Root, path, name, temp string, selected *fixedInput, proposal fixedVersion, check func(*os.Root, string) error, exclusive bool, requireLiveParent bool) error {
	return s.publishFixedInput(ctx, parent, path, name, temp, selected, proposal, check, exclusive, requireLiveParent, nil, false)
}
func (s *Store) publishFixedInput(ctx context.Context, parent *os.Root, path, name, temp string, selected *fixedInput, proposal fixedVersion, check func(*os.Root, string) error, exclusive bool, requireLiveParent bool, capturedCheck func(*os.Root, string) error, expectedPresent bool) error {
	return s.publishFixedInputFenced(ctx, parent, path, name, temp, selected, proposal, check, exclusive, requireLiveParent, capturedCheck, expectedPresent, nil, false)
}

func (s *Store) publishFixedInputFenced(ctx context.Context, parent *os.Root, path, name, temp string, selected *fixedInput, proposal fixedVersion, check func(*os.Root, string) error, exclusive bool, requireLiveParent bool, capturedCheck func(*os.Root, string) error, expectedPresent bool, pureCheck func(context.Context) error, anchored bool) (returned error) {
	out := FixedOutcome{Target: path}
	defer func() { out, returned = projectFixedGateOutcome(out, returned) }()
	if expectedPresent && (selected == nil || capturedCheck == nil || exclusive) {
		return ErrChanged
	}
	pathSelection, closePathSelection, err := s.selectDirectoryPathForOperation(ctx, path, parent)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closePathSelection(); closeErr != nil {
			if observed, ok := FixedOutcomeFromError(returned); ok {
				out = stickyFixedOutcome(out, observed)
			}
			out.RecoveryRequired = out.RecoveryRequired || out.Published || out.Committed
			returned = errors.Join(returned, fixedFailure(out, closeErr))
		}
	}()
	live := func() error { return pathSelection.Check(ctx, requireLiveParent) }
	if err = live(); err != nil {
		return err
	}
	var release func() error
	var gate *heldFixedReadGate
	if pureCheck == nil {
		release, err = fixedGate(ctx, parent, true)
	} else {
		originalID := ""
		if selected != nil {
			originalID = selected.version.ID
		}
		release, gate, err = checkedFixedGate(ctx, parent, name, originalID, proposal.ID)
	}
	if err != nil {
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	pure := func() error {
		if pureCheck == nil {
			return nil
		}
		return runPublicationCheck(ctx, gate, pureCheck)
	}
	if err = fixedGuard(parent, name); err != nil {
		return err
	}
	if check != nil {
		if err = check(parent, name); err != nil {
			return err
		}
	}
	if err = s.fixedProbe("before-capture", parent, name); err != nil {
		return err
	}
	if err = live(); err != nil {
		return err
	}
	if pureCheck != nil {
		if err = pure(); err != nil {
			return err
		}
		if err = live(); err != nil {
			return err
		}
		if check != nil {
			if err = check(parent, name); err != nil {
				return err
			}
		}
	}
	intentSHA := fixedIntent(ctx)
	if intentSHA == "" && expectedPresent && pureCheck == nil {
		if handled, err := s.exchangeTypedCandidate(ctx, path, parent, name, temp, selected, proposal, check, capturedCheck, anchored, &out); handled {
			return err
		}
	}
	if !expectedPresent && intentSHA == "" && (exclusive || selected == nil) {
		if err = linkFileVersion(ctx, parent, parent, temp, name, proposal); err != nil {
			return err
		}
		out.Published, out.Committed = true, true
		if err = syncDirectory(parent); err != nil {
			return &FixedError{FixedOutcome{Status: "published-durability-unconfirmed", Published: true, Committed: true, Target: path}, err}
		}
		out.Durable = true
		if pureCheck != nil {
			out = FixedOutcome{Status: "published-check-unconfirmed", Published: true, Committed: true, Durable: true, Target: path}
			if err = s.fixedProbe("linked", parent, name); err != nil {
				return &FixedError{out, err}
			}
			if err = pure(); err != nil {
				return &FixedError{out, err}
			}
			if err = live(); err != nil {
				return &FixedError{out, err}
			}
			if !fixedMatches(parent, name, proposal) {
				return &FixedError{out, ErrChanged}
			}
		}
		return nil
	}
	out = FixedOutcome{Status: "pending", Target: path, RecoveryPath: relativeJoin(func() string { parent, _ := splitRelative(path); return parent }(), fixedMarker(name)), RecoveryRequired: true}
	marker := fixedMarker(name)
	staging := marker + ".prepare-" + strings.TrimPrefix(temp, ".tenetora-write-")
	if err = fixedPreparationBound(ctx, parent, marker); err != nil {
		return err
	}
	private, err := createPrivateDirectory(ctx, parent, staging)
	if err != nil {
		if directoryRootFailed(err) {
			return fixedFailure(out, err)
		}
		return err
	}
	defer private.Close()
	out.Status = "preparation-recovery-required"
	out.RecoveryPath = relativeJoin(func() string { parent, _ := splitRelative(path); return parent }(), staging)
	if err = s.fixedProbe("preparing", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	parentID, e := removalDirectoryID(parent)
	if e != nil {
		return fixedFailure(out, e)
	}
	directoryID, e := removalDirectoryID(private)
	if e != nil {
		return fixedFailure(out, e)
	}
	previous := fixedVersion{}
	if selected != nil {
		previous = selected.version
		if intentSHA != "" || proposal.Generation != "" {
			previous.Generation, err = retainedFileGeneration(selected.file)
			if err != nil {
				return fixedFailure(out, err)
			}
		}
	}
	journal := fixedJournal{Format: fixedFormat, ParentID: parentID, DirectoryID: directoryID, Target: name, TargetHash: s.fixedTargetHash(path), Previous: previous, Proposal: proposal, IntentSHA: intentSHA, PriorPresent: selected != nil}
	raw, _ := json.Marshal(journal)
	if err = linkFileVersion(ctx, parent, private, temp, "proposal", proposal); err != nil {
		return fixedFailure(out, err)
	}
	if err = fixedWriteFile(private, "journal.json", append(raw, '\n')); err != nil {
		return fixedFailure(out, err)
	}
	if err = syncDirectory(private); err == nil {
		err = syncDirectory(parent)
	}
	if err != nil {
		return fixedFailure(out, err)
	}
	if err = s.fixedProbe("prepared", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	// A canonical pending marker is never exposed without a complete durable
	// journal. A crash while preparing leaves the old public version readable.
	if err = moveDirectoryVersion(ctx, parent, parent, staging, marker, private); err != nil {
		return fixedFailure(out, err)
	}
	// The retained staging root still names the pre-move path. Re-open the
	// canonical marker so later file creation and metadata checks resolve the
	// same moved directory rather than a path that no longer exists.
	private, err = parent.OpenRoot(marker)
	if err != nil {
		return fixedFailure(out, fmt.Errorf("reopen fixed marker: %w", err))
	}
	defer private.Close()
	if err = syncDirectory(parent); err != nil {
		return fixedFailure(out, err)
	}
	out.Status = "pending"
	out.RecoveryPath = relativeJoin(func() string { parent, _ := splitRelative(path); return parent }(), marker)
	if err = s.fixedProbe("journal", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	if pureCheck != nil {
		if err = pure(); err != nil {
			return fixedFailure(out, err)
		}
		if err = live(); err != nil {
			return fixedFailure(out, err)
		}
		if check != nil {
			if err = check(parent, name); err != nil {
				return fixedFailure(out, err)
			}
		}
	}
	if selected != nil {
		if err = namespaceFileVersion(ctx, parent, private, name, "previous", selected, false); err != nil {
			return fixedFailure(out, fmt.Errorf("capture previous: %w", err))
		}
		// The captured copy now lives under the private control directory. Its
		// new name must be durable there before the parent fence is claimed, so
		// sync the destination first and the still-named parent second.
		if err = s.syncFixedDirectory("captured-directory", private); err != nil {
			return fixedFailure(out, fmt.Errorf("sync captured directory: %w", err))
		}
		if err = s.syncFixedDirectory("captured-parent", parent); err != nil {
			return fixedFailure(out, fmt.Errorf("sync captured parent: %w", err))
		}
		if err = s.fixedProbe("captured", parent, name); err != nil {
			return fixedFailure(out, fmt.Errorf("probe captured: %w", err))
		}
		capturedErr := error(nil)
		if capturedCheck != nil {
			capturedErr = capturedCheck(private, "previous")
		}
		if !fixedMatches(private, "previous", selected.version) || capturedErr != nil {
			recovered, recoverErr := s.recoverFixedLocked(ctx, parent, path, name, private, journal, false)
			out = mergeRecoveredFixedOutcome(out, recovered, recoverErr)
			refusal := mergeCompletion(ErrChanged, capturedErr)
			if recoverErr != nil {
				return &FixedError{Outcome: out, Cause: mergeCompletion(refusal, recoverErr)}
			}
			return refusal
		}
	}
	if !fixedMatches(private, "proposal", proposal) {
		return fixedFailure(out, fmt.Errorf("check proposal: %w", ErrChanged))
	}
	if err = ctx.Err(); err != nil {
		return fixedFailure(out, err)
	}
	if err = s.fixedProbe("before-link", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	if err = live(); err != nil {
		return fixedFailure(out, err)
	}
	if selected != nil && capturedCheck != nil {
		if err = capturedCheck(private, "previous"); err != nil {
			return fixedFailure(out, err)
		}
	}
	if pureCheck != nil {
		if err = pure(); err != nil {
			return fixedFailure(out, err)
		}
		if err = live(); err != nil {
			return fixedFailure(out, err)
		}
		if !fixedMatches(private, "proposal", proposal) {
			return fixedFailure(out, ErrChanged)
		}
		if selected != nil && capturedCheck != nil {
			if err = capturedCheck(private, "previous"); err != nil {
				return fixedFailure(out, err)
			}
		}
	}
	if err = linkFileVersion(ctx, private, parent, "proposal", name, proposal); err != nil {
		return fixedFailure(out, err)
	}
	out.Published = true
	if selected == nil {
		out.Committed = true
	}
	out.Status = "published-recovery-required"
	if err = syncDirectory(parent); err != nil {
		return fixedFailure(out, err)
	}
	if err = s.fixedProbe("linked", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	if err = live(); err != nil {
		return fixedFailure(out, err)
	}
	if !fixedMatches(parent, name, proposal) || selected != nil && !fixedMatches(private, "previous", selected.version) {
		return fixedFailure(out, ErrChanged)
	}
	if selected != nil && capturedCheck != nil {
		if err = capturedCheck(private, "previous"); err != nil {
			return fixedFailure(out, err)
		}
	}
	if pureCheck != nil {
		if err = pure(); err != nil {
			return fixedFailure(out, err)
		}
		if err = live(); err != nil {
			return fixedFailure(out, err)
		}
		if !fixedMatches(parent, name, proposal) || selected != nil && !fixedMatches(private, "previous", selected.version) {
			return fixedFailure(out, ErrChanged)
		}
		if selected != nil && capturedCheck != nil {
			if err = capturedCheck(private, "previous"); err != nil {
				return fixedFailure(out, err)
			}
		}
	}
	terminal, _ := json.Marshal(struct{ Format, JournalSHA string }{"tenetora-go-fixed-terminal-v1", contentDigest(raw)})
	if err = fixedWriteFile(private, "committed.json", append(terminal, '\n')); err != nil {
		out = s.authenticatedFixedTerminal(parent, private, path, name, journal, out)
		return fixedFailure(out, fmt.Errorf("write committed: %w", err))
	}
	// committed.json lives in the private control directory. That directory
	// entry must be durable before the parent publication fence is claimed,
	// otherwise a crash could lose the terminal record while the parent was
	// already reported durable. Inner-to-outer: private, then parent.
	if err = s.syncFixedDirectory("committed-directory", private); err != nil {
		out = s.authenticatedFixedTerminal(parent, private, path, name, journal, out)
		out.Durable = false
		return fixedFailure(out, fmt.Errorf("sync committed directory: %w", err))
	}
	if err = s.syncFixedDirectory("committed-parent", parent); err != nil {
		out = s.authenticatedFixedTerminal(parent, private, path, name, journal, out)
		out.Durable = false
		return fixedFailure(out, fmt.Errorf("sync committed parent: %w", err))
	}
	out.Durable = true
	out.Committed = true
	out.Status = "committed-cleanup-required"
	if err = s.fixedProbe("terminal", parent, name); err != nil {
		return fixedFailure(out, fmt.Errorf("probe terminal: %w", err))
	}
	if pureCheck != nil {
		if err = pure(); err != nil {
			return fixedFailure(out, err)
		}
		if err = live(); err != nil {
			return fixedFailure(out, err)
		}
		if !fixedMatches(parent, name, proposal) || selected != nil && !fixedMatches(private, "previous", selected.version) {
			return fixedFailure(out, fmt.Errorf("check terminal matches: %w", ErrChanged))
		}
	}
	if intentSHA != "" {
		return nil
	}
	cleanupContext := ctx
	if !requireLiveParent {
		cleanupContext = context.WithValue(ctx, fixedPinnedCleanupKey{}, true)
	}
	recovered, err := s.recoverFixedLocked(cleanupContext, parent, path, name, private, journal, true)
	out = mergeRecoveredFixedOutcome(out, recovered, err)
	if err != nil {
		return &FixedError{Outcome: out, Cause: err}
	}
	return nil
}

// The named barriers expose only a same-package fault/observation seam. The
// production operation always calls the actual platform directory barrier in
// this order; a rejected or failed barrier never becomes fresh durability.
func (s *Store) syncFixedDirectory(role string, root *os.Root) error {
	if err := s.fixedProbe("barrier:"+role, root, "."); err != nil {
		return err
	}
	return syncDirectory(root)
}
func (s *Store) readFixedJournal(parent, private *os.Root, path, name string) (fixedJournal, bool, error) {
	var journal fixedJournal
	raw, journalInput, err := selectFileVersionAt(context.Background(), private, "journal.json", 4096)
	if err != nil {
		return journal, false, ErrFixedConflict
	}
	defer journalInput.close()
	if journalInput.version.Mode != 0600 || strictjson.DecodeFields(raw, &journal, "format", "parent_id", "directory_id", "target", "target_hash", "previous", "proposal", "intent_sha256", "prior_present") != nil || journal.Format != fixedFormat || journal.Target != name || journal.TargetHash != s.fixedTargetHash(path) {
		return journal, false, ErrFixedConflict
	}
	parentID, e := removalDirectoryID(parent)
	directoryID, e2 := removalDirectoryID(private)
	if e != nil || e2 != nil || parentID != journal.ParentID || directoryID != journal.DirectoryID {
		return journal, false, ErrFixedConflict
	}
	if privateDirectoryProfile(private) != nil {
		return journal, false, ErrFixedConflict
	}
	if !validFixedGenerations(journal) || !platformValidProfile(journal.Proposal.Mode, journal.Proposal.NativeProfile) || journal.PriorPresent && !platformValidProfile(journal.Previous.Mode, journal.Previous.NativeProfile) {
		return journal, false, ErrFixedConflict
	}
	var terminal struct{ Format, JournalSHA string }
	t, terminalInput, e := selectFileVersionAt(context.Background(), private, "committed.json", 4096)
	if errors.Is(e, fs.ErrNotExist) {
		return journal, false, nil
	}
	if e != nil {
		return journal, false, ErrFixedConflict
	}
	defer terminalInput.close()
	// journal serialization is canonical before its trailing newline.
	expected, _ := json.Marshal(journal)
	if terminalInput.version.Mode != 0600 || strictjson.DecodeFields(t, &terminal, "Format", "JournalSHA") != nil || terminal.Format != "tenetora-go-fixed-terminal-v1" || terminal.JournalSHA != contentDigest(expected) {
		return journal, false, ErrFixedConflict
	}
	return journal, true, nil
}

func validFixedGenerations(j fixedJournal) bool {
	return (j.Previous.Generation == "" || j.PriorPresent && removalDigest.MatchString(j.Previous.Generation)) &&
		(j.Proposal.Generation == "" || removalDigest.MatchString(j.Proposal.Generation))
}
func (s *Store) RecoverFixed(ctx context.Context, path string) (out FixedOutcome, returned error) {
	return s.recoverFixed(ctx, path, nil)
}
func (s *Store) recoverFixed(ctx context.Context, path string, pair *fixedPublicationPair) (out FixedOutcome, returned error) {
	defer func() { out, returned = projectFixedGateOutcome(out, returned) }()
	changed := false
	defer func() { returned = retainNamespaceEffects(returned, changed) }()
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return out, err
	}
	out = FixedOutcome{Status: "not-needed", Target: path}
	known := FixedOutcome{Target: path}
	defer retainFixedReturnFacts(&out, &returned, &known)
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
	if err = s.fixedProbe("recover-selected", parent, name); err != nil {
		return out, err
	}
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return out, err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	if err = fence(); err != nil {
		return out, fixedConflict(path, fixedMarker(name), err)
	}
	if pair != nil {
		parentID, e := removalDirectoryID(parent)
		if e != nil || parentID != pair.before.ParentID {
			return out, fixedConflict(path, fixedMarker(name), ErrFixedConflict)
		}
	}
	records, err := fixedRecordNames(ctx, parent, name, 17)
	if err != nil {
		return out, fixedConflict(path, fixedMarker(name), err)
	}
	// Authenticate every record before settling any of them. One foreign
	// preparation must not permit partial cleanup of this exact transaction.
	if pair != nil {
		for _, recordName := range records {
			if err = fence(); err != nil {
				return out, fixedConflict(path, recordName, err)
			}
			record, e := s.readFixedRecoveryRecord(ctx, parent, path, name, recordName, pair)
			if e != nil {
				return out, fixedConflict(path, recordName, e)
			}
			record.close()
		}
		if err = s.fixedProbe("recover-publication-validated", parent, name); err != nil {
			return out, fixedConflict(path, fixedMarker(name), err)
		}
	}
	for _, recordName := range records {
		if err = fence(); err != nil {
			return out, fixedConflict(path, recordName, err)
		}
		value, e := s.recoverFixedRecordLocked(ctx, parent, path, name, recordName, pair)
		known = stickyFixedOutcome(known, value)
		out = value
		if e != nil {
			return out, e
		}
		// A successful record recovery has retired its exact control receipt.
		// Preserve that fact across later records and the outer fence's Close.
		changed = true
		if err = s.fixedProbe("recover-record-complete", parent, name); err != nil {
			return out, err
		}
	}
	return out, nil
}
func (s *Store) recoverFixedLocked(ctx context.Context, parent *os.Root, path, name string, private *os.Root, journal fixedJournal, terminal bool, recordNames ...string) (FixedOutcome, error) {
	recordName := fixedMarker(name)
	if len(recordNames) == 1 {
		recordName = recordNames[0]
	}
	return s.recoverFixedJournalLocked(ctx, parent, path, name, private, journal, terminal, recordName, nil)
}
func (s *Store) recoverFixedJournalLocked(ctx context.Context, parent *os.Root, path, name string, private *os.Root, journal fixedJournal, terminal bool, recordName string, pair *fixedPublicationPair) (out FixedOutcome, returned error) {
	changed := false
	defer func() { returned = retainNamespaceEffects(returned, changed) }()
	if journal.IntentSHA != "" {
		value := FixedOutcome{Status: "domain-finalizer-required", Target: path, RecoveryPath: fixedMarker(name), RecoveryRequired: true}
		return value, &FixedError{value, ErrFixedFinalizerRequired}
	}
	if err := pair.check(journal); err != nil {
		return FixedOutcome{Target: path}, fixedConflict(path, recordName, err)
	}
	if receipt, raw, info, e := s.readCleanupReceipt(parent, path, name, recordName); e == nil {
		if e = pair.checkReceipt(receipt); e != nil {
			info.close()
			return FixedOutcome{Target: path}, fixedConflict(path, recordName, e)
		}
		return s.resumeOrdinaryCleanup(ctx, parent, path, name, receipt, raw, info)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return FixedOutcome{Target: path}, fixedConflict(path, recordName, e)
	}
	if receipt, raw, info, e := s.readInternalCleanupReceipt(parent, private, path, name, recordName); e == nil {
		if e = pair.checkReceipt(receipt); e != nil {
			info.close()
			return FixedOutcome{Target: path}, fixedConflict(path, recordName, e)
		}
		return s.resumeOrdinaryCleanup(ctx, parent, path, name, receipt, raw, info)
	} else if !errors.Is(e, fs.ErrNotExist) {
		return FixedOutcome{Target: path}, fixedConflict(path, recordName, e)
	}
	out = FixedOutcome{Status: "recovered", Target: path, RecoveryPath: recordName}
	fail := func(e error) (FixedOutcome, error) {
		out.Status = "recovery-conflict"
		out.RecoveryRequired = true
		return out, &FixedError{out, e}
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return fail(err)
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	if err = fence(); err != nil {
		return fail(err)
	}
	_, previousErr := private.Lstat("previous")
	previous := previousErr == nil
	_, publicErr := parent.Lstat(name)
	public := publicErr == nil
	if previousErr != nil && !errors.Is(previousErr, fs.ErrNotExist) || publicErr != nil && !errors.Is(publicErr, fs.ErrNotExist) {
		return fail(ErrFixedConflict)
	}
	if terminal {
		if !public || !fixedMatches(parent, name, journal.Proposal) || !previous || !fixedMatches(private, "previous", journal.Previous) {
			return fail(ErrFixedConflict)
		}
		out.Published = true
		out.Committed = true
		out.Status = "recovered-committed-durability-unconfirmed"
		if err := s.confirmFixedTerminal(parent, private, journal); err != nil {
			return fail(err)
		}
		out.Durable = true
		out.Status = "recovered-committed"
	} else if previous {
		_, previousInput, selectErr := selectExpectedFileVersion(ctx, private, "previous", 64*1024*1024, journal.Previous)
		if errors.Is(selectErr, ErrChanged) && platformAllowForeignPrevious(journal.Previous) {
			_, previousInput, selectErr = selectObservedFileVersionAt(ctx, private, "previous", 64*1024*1024)
		}
		if selectErr != nil {
			return fail(selectErr)
		}
		defer previousInput.close()
		foreign := previousInput.version != journal.Previous
		if foreign && pair != nil {
			return fail(ErrChanged)
		}
		if foreign && !platformAllowForeignPrevious(journal.Previous) {
			return fail(ErrChanged)
		}
		if err := s.fixedProbe("recovery-previous-validated", parent, name); err != nil {
			return fail(err)
		}
		if public {
			if err := previousInput.check(ctx, private, "previous", 64*1024*1024); err != nil {
				return fail(err)
			}
			if !fixedMatches(parent, name, journal.Proposal) {
				return fail(ErrFixedConflict)
			}
			_, proposalInput, selectErr := selectExpectedFileVersion(ctx, parent, name, 64*1024*1024, journal.Proposal)
			if selectErr != nil {
				return fail(selectErr)
			}
			defer proposalInput.close()
			if proposalInput.version != journal.Proposal {
				return fail(ErrFixedConflict)
			}
			if err := namespaceFileVersion(ctx, parent, private, name, "rolled-back-proposal", proposalInput, false); err != nil {
				return fail(err)
			}
			changed = true
			if !fixedMatches(private, "rolled-back-proposal", journal.Proposal) {
				return fail(ErrFixedConflict)
			}
		}
		if err := previousInput.check(ctx, private, "previous", 64*1024*1024); err != nil {
			return fail(err)
		}
		if err := namespaceFileVersion(ctx, private, parent, "previous", name, previousInput, false); err != nil {
			return fail(err)
		}
		changed = true
		out.Status = "restored-previous"
		if foreign {
			out.Status = "restored-foreign"
		}
	} else if public {
		if pair != nil && !fixedMatches(parent, name, journal.Previous) {
			return fail(ErrFixedConflict)
		}
		if fixedMatches(parent, name, journal.Proposal) {
			return fail(ErrFixedConflict)
		}
		out.Status = "aborted-before-capture"
	} else {
		return fail(ErrFixedConflict)
	}
	if err := syncDirectory(parent); err != nil {
		return fail(err)
	}
	if err = fence(); err != nil {
		return fail(err)
	}
	return s.finishOrdinaryFixed(ctx, parent, private, path, name, recordName, journal, out, pair)

}

func FixedOutcomeFromError(err error) (FixedOutcome, bool) {
	var failure *FixedError
	if errors.As(err, &failure) {
		return failure.Outcome, true
	}
	return FixedOutcome{}, false
}

// RecoverFixedDirectory is a bounded mutating discovery operation. Domain
// writers call it under their existing lock before enumerating live records.
// Read-only directory APIs never call it or ignore a missing captured target.
func (s *Store) RecoverFixedDirectory(ctx context.Context, path string, limit int) (out []FixedOutcome, returned error) {
	defer func() {
		var failed *fixedGateReleaseError
		if errors.As(returned, &failed) {
			for i := range out {
				out[i].Durable = false
			}
		}
	}()
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return nil, err
	}
	out = []FixedOutcome{}
	if limit < 1 || limit > 256 {
		return out, errors.New("fixed recovery limit must be 1..256")
	}
	var directory *os.Root
	var err error
	if path == "" {
		directory, err = s.root.OpenRoot(".")
	} else {
		parent, name, e := s.parent(path, false)
		if e != nil {
			if errors.Is(e, fs.ErrNotExist) {
				return out, nil
			}
			return out, e
		}
		named, e := parent.Lstat(name)
		if e != nil {
			parent.Close()
			if errors.Is(e, fs.ErrNotExist) {
				return out, nil
			}
			return out, e
		}
		if !named.IsDir() || redirected(named) {
			parent.Close()
			return out, fixedConflict(path, markerForRecoveryDirectory(path), ErrFixedConflict)
		}
		directory, e = openInputDirectory(parent, name)
		parent.Close()
		if e != nil {
			return out, e
		}
	}
	if err != nil {
		return out, err
	}
	defer directory.Close()
	fence, closeFence, e := s.fixedRecoveryFence(ctx, relativeJoin(path, "recovery-directory-placeholder"), directory)
	if e != nil {
		return out, e
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	if e = s.fixedProbe("recover-directory-selected", directory, ""); e != nil {
		return out, e
	}
	release, err := fixedGate(ctx, directory, true)
	if err != nil {
		return out, err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	if err = fence(); err != nil {
		return out, fixedConflict(path, markerForRecoveryDirectory(path), err)
	}
	records, err := fixedRecordNames(ctx, directory, "", limit)
	if err != nil {
		return out, fixedConflict(path, markerForRecoveryDirectory(path), err)
	}
	for _, recordName := range records {
		if err = fence(); err != nil {
			return out, fixedConflict(path, recordName, err)
		}
		name, e := s.describeFixedRecord(directory, path, recordName)
		if e != nil {
			return out, fixedConflict(path, recordName, e)
		}
		target := relativeJoin(path, name)
		value, e := s.recoverFixedRecordLocked(ctx, directory, target, name, recordName)
		out = append(out, value)
		if e != nil {
			return out, e
		}
	}
	return out, nil
}

func fixedConflict(path, record string, cause error) error {
	return &FixedError{FixedOutcome{Status: "recovery-conflict", Target: path, RecoveryPath: record, RecoveryRequired: true}, cause}
}

func markerForRecoveryDirectory(path string) string {
	if path == "" {
		return fixedPrefix + "*"
	}
	return path + "/" + fixedPrefix + "*"
}

func (s *Store) fixedLiveParent(path string, expected fs.FileInfo) error {
	named, err := os.Lstat(s.path)
	if err != nil || !named.IsDir() || redirected(named) {
		return ErrChanged
	}
	root, e := s.RootInfo()
	if e != nil || !os.SameFile(named, root) || named.Mode() != root.Mode() {
		return ErrChanged
	}
	current, _, err := s.parent(path, false)
	if err != nil {
		return ErrChanged
	}
	defer current.Close()
	info, err := current.Stat(".")
	if err != nil || !os.SameFile(expected, info) || expected.Mode() != info.Mode() {
		return ErrChanged
	}
	return nil
}

func fixedPreparationBound(ctx context.Context, parent *os.Root, marker string) error {
	prefix := marker + ".prepare-"
	count := 0
	return scanDirectoryNames(ctx, parent, func(name string) error {
		if strings.HasPrefix(name, prefix) {
			count++
			if count >= 16 {
				return errors.New("fixed preparation recovery bound reached; unknown entries retained")
			}
		}
		return nil
	})
}

type fixedPinnedCleanupKey struct{}

func (s *Store) fixedLiveParentVersion(path string, parent *os.Root, expected directoryVersion) error {
	if err := expected.check(parent); err != nil {
		return err
	}
	liveRoot, err := os.OpenRoot(s.path)
	if err != nil {
		return ErrChanged
	}
	defer liveRoot.Close()
	if err := sameDirectoryRoots(s.root, liveRoot); err != nil {
		return err
	}
	current, _, err := s.parent(path, false)
	if err != nil {
		return ErrChanged
	}
	defer current.Close()
	return expected.check(current)
}
func (s *Store) fixedRecoveryFence(ctx context.Context, path string, parent *os.Root) (func() error, func() error, error) {
	selected, closeSelection, err := s.selectDirectoryPathForOperation(ctx, path, parent)
	if err != nil {
		return nil, nil, err
	}
	return func() error {
		pinned, _ := ctx.Value(fixedPinnedCleanupKey{}).(bool)
		return selected.Check(ctx, !pinned)
	}, closeSelection, nil
}
func (s *Store) authenticatedFixedTerminal(parent, private *os.Root, path, name string, journal fixedJournal, out FixedOutcome) FixedOutcome {
	actual, terminal, err := s.readFixedJournal(parent, private, path, name)
	expectedRaw, _ := json.Marshal(journal)
	actualRaw, _ := json.Marshal(actual)
	if err == nil && terminal && contentDigest(actualRaw) == contentDigest(expectedRaw) && fixedMatches(parent, name, journal.Proposal) && (!journal.PriorPresent || fixedMatches(private, "previous", journal.Previous)) {
		out.Published = true
		out.Committed = true
		out.Durable = false
		out.Status = "committed-durability-unconfirmed"
	}
	return out
}

func (s *Store) confirmFixedTerminal(parent, private *os.Root, journal fixedJournal) error {
	expected, _ := json.Marshal(journal)
	terminal, _ := json.Marshal(struct{ Format, JournalSHA string }{"tenetora-go-fixed-terminal-v1", contentDigest(expected)})
	expected = append(terminal, '\n')
	raw, held, err := selectFileVersionAt(context.Background(), private, "committed.json", 4096)
	if err != nil {
		return err
	}
	defer held.close()
	if held.version.Mode != 0600 || contentDigest(raw) != contentDigest(expected) {
		return ErrFixedConflict
	}
	check := func() error { return held.check(context.Background(), private, "committed.json", 4096) }
	if err := check(); err != nil {
		return err
	}
	if err := syncHeldPublication(held.file); err != nil {
		return err
	}
	// Recovery must establish the same inner-to-outer terminal barriers as
	// the original publisher. Syncing the file and outer parent alone cannot
	// confirm the committed.json entry in its private control directory.
	if err := s.syncFixedDirectory("recovery-committed-directory", private); err != nil {
		return fmt.Errorf("sync recovered committed directory: %w", err)
	}
	if err := s.syncFixedDirectory("recovery-committed-parent", parent); err != nil {
		return fmt.Errorf("sync recovered committed parent: %w", err)
	}
	return check()
}

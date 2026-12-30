package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const fixedExchangeFormat = "tenetora-go-fixed-exchange-v3"
const fixedAnchoredExchangeFormat = "tenetora-go-fixed-anchored-exchange-v1"
const fixedExchangeTerminal = "tenetora-go-fixed-exchange-terminal-v3"
const fixedExchangeTransfer = "tenetora-go-fixed-exchange-transfer-v1"
const fixedExchangeTransferSuffix = ".transfer.json"

var fixedExchangeSlot = lazypattern.New(`^\.tenetora-exchange-[a-f0-9]{32}$`)
var fixedExchangeUnsupported = errors.New("atomic file exchange is unsupported")

type exchangeJournal struct {
	Format     string       `json:"format"`
	ParentID   string       `json:"parent_id"`
	MarkerID   string       `json:"marker_id"`
	Target     string       `json:"target"`
	TargetHash string       `json:"target_hash"`
	Slot       string       `json:"slot"`
	Staging    string       `json:"staging,omitempty"`
	Previous   fixedVersion `json:"previous"`
	Proposal   fixedVersion `json:"proposal"`
}

type exchangeTerminal struct {
	Format   string          `json:"format"`
	Decision string          `json:"decision"`
	MarkerID string          `json:"marker_id"`
	Journal  exchangeJournal `json:"journal"`
}

type exchangeRecovery struct {
	journal  exchangeJournal
	decision string
	transfer bool
	prepare  *fixedInput
	terminal *fixedInput
}

func (r *exchangeRecovery) close() {
	if r != nil {
		r.prepare.close()
		r.terminal.close()
	}
}

func (r *exchangeRecovery) recoveryName() string {
	name := fixedMarker(r.journal.Target)
	if r.transfer {
		return name + fixedExchangeTransferSuffix
	}
	return name
}

// ReplaceExistingIfDigest keeps the same conditional publication contract
// with an atomic exchange on a supported filesystem. The caller must hold
// its usual domain lock. An ordinary caller can continue to use ReplaceIfDigest.
func (s *Store) ReplaceExistingIfDigest(ctx context.Context, path, expected string, content []byte, limit int64) error {
	policy, _ := ctx.Value(artifactPolicyKey{}).(ArtifactCheck)
	if runtime.GOOS != "darwin" || policy != nil || fixedIntent(ctx) != "" {
		return s.ReplaceIfDigest(ctx, path, expected, content, limit)
	}
	if !removalDigest.MatchString(expected) || limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid content-version replacement")
	}
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return err
	}
	parent, name, err := s.parent(path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	directory, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	if !supportsFixedExchange(directory) || privateDirectoryProfile(parent) != nil {
		if batch, ok := ctx.Value(exchangeCleanupBatchKey{}).(*[]deferredExchangeCleanup); ok && len(*batch) > 0 {
			return ErrChanged
		}
		return s.ReplaceIfDigest(ctx, path, expected, content, limit)
	}
	err = s.publishFixedExchange(ctx, path, expected, content, limit, parent, directory, name)
	if err == fixedExchangeUnsupported {
		return s.ReplaceIfDigest(ctx, path, expected, content, limit)
	}
	return err
}

func (s *Store) publishFixedExchange(ctx context.Context, path, expected string, content []byte, limit int64, parent *os.Root, directory *os.File, name string) (returned error) {
	gateOutcome := FixedOutcome{Target: path}
	defer func() { _, returned = projectFixedGateOutcome(gateOutcome, returned) }()
	if int64(len(content)) > 64*1024*1024 {
		return ErrChanged
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return err
	}
	defer func() {
		if release != nil {
			returned = mergeCompletion(returned, release())
		}
	}()
	if err = fence(); err != nil {
		return err
	}
	if err = fixedGuard(parent, name); err != nil {
		return err
	}
	if batch, ok := ctx.Value(exchangeCleanupBatchKey{}).(*[]deferredExchangeCleanup); ok && len(*batch) > 0 {
		if err := s.verifyDeferredFixedExchange(ctx, parent, (*batch)[0]); err != nil {
			return err
		}
	}
	_, original, err := selectFileVersionProfile(ctx, parent, name, limit, fixedVersion{}, false, false, false)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer original.close()
	if original.version.SHA != expected {
		return ErrChanged
	}
	if original.version.Mode != 0600 {
		releaseErr := release()
		release = nil
		if releaseErr != nil {
			return releaseErr
		}
		err := s.ReplaceIfDigest(ctx, path, expected, content, limit)
		if observed, ok := FixedOutcomeFromError(err); ok {
			gateOutcome = observed
		}
		return err
	}
	slot, err := exchangeTemporary(".tenetora-exchange-")
	if err != nil {
		return err
	}
	candidate, err := writeBoundExchangeInput(ctx, parent, slot, func(string) ([]byte, error) { return content, nil }, false)
	if err != nil {
		return err
	}
	defer candidate.close()
	// Both private files must finish flushing before the prepare record can
	// enter its fixed name. Neither flush changes the public target.
	ready := make(chan error, 1)
	go func() { ready <- candidate.file.Sync() }()
	waitForCandidate := sync.OnceValue(func() error { return <-ready })
	return s.commitFixedExchange(ctx, path, parent, directory, name, slot, "", original, candidate, limit, fence, nil, nil, waitForCandidate, nil, &gateOutcome)
}

type preferPrivateExchange struct{}

// PreferPrivateExchange opts an ordinary typed replacement into private
// exchange on a supported filesystem. Callers using an authorization proof
// must finalize it while holding their writer lock. Recovery can retire the
// staging links if the writer dies before finalization.
func PreferPrivateExchange(ctx context.Context) context.Context {
	return context.WithValue(ctx, preferPrivateExchange{}, true)
}

func (s *Store) exchangeTypedCandidate(ctx context.Context, path string, parent *os.Root, name, temp string, original *fixedInput, proposed fixedVersion, check, capturedCheck func(*os.Root, string) error, anchored bool, observed ...*FixedOutcome) (handled bool, returned error) {
	preferred, _ := ctx.Value(preferPrivateExchange{}).(bool)
	policy, _ := ctx.Value(artifactPolicyKey{}).(ArtifactCheck)
	if anchored || !preferred || runtime.GOOS != "darwin" || policy != nil || original.version.Mode != 0600 || proposed.Mode != 0600 || privateDirectoryProfile(parent) != nil {
		return false, nil
	}
	directory, err := parent.Open(".")
	if err != nil {
		return true, err
	}
	defer directory.Close()
	if !supportsFixedExchange(directory) {
		return false, nil
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return true, err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	slot, err := exchangeTemporary(".tenetora-exchange-")
	if err != nil {
		return true, err
	}
	if err := linkFileVersion(ctx, parent, parent, temp, slot, proposed); err != nil {
		return true, err
	}
	candidate, err := selectMatchingFileVersion(ctx, parent, slot, 64*1024*1024, proposed)
	if err != nil {
		return true, err
	}
	defer candidate.close()
	exchangeOutcome := FixedOutcome{Target: path}
	err = s.commitFixedExchange(ctx, path, parent, directory, name, slot, "", original, candidate, 64*1024*1024, fence, check, capturedCheck, nil, nil, &exchangeOutcome)
	if err == fixedExchangeUnsupported {
		return false, nil
	}
	for _, target := range observed {
		if target != nil {
			*target = exchangeOutcome
		}
	}
	return true, err
}

func (s *Store) exchangeAnchoredCandidate(ctx context.Context, path string, parent *os.Root, name, temporary string, original *fixedInput, proposed fixedVersion, check, capturedCheck func(*os.Root, string) error, authorize func(PublicationProof) error, anchor func(func(PublicationProof) error, bool) error) (handled bool, returned error) {
	gateOutcome := FixedOutcome{Target: path}
	defer func() { _, returned = projectFixedGateOutcome(gateOutcome, returned) }()
	preferred, _ := ctx.Value(preferPrivateExchange{}).(bool)
	policy, _ := ctx.Value(artifactPolicyKey{}).(ArtifactCheck)
	if !preferred || runtime.GOOS != "darwin" || policy != nil || original.version.Mode != 0600 || proposed.Mode != 0600 || privateDirectoryProfile(parent) != nil {
		return false, nil
	}
	directory, err := parent.Open(".")
	if err != nil {
		return true, err
	}
	defer directory.Close()
	if !supportsFixedExchange(directory) {
		return false, nil
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return true, err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return true, err
	}
	defer func() {
		if release != nil {
			returned = mergeCompletion(returned, release())
		}
	}()
	if err := errors.Join(fence(), fixedGuard(parent, name), check(parent, name)); err != nil {
		return true, err
	}
	candidate, err := selectMatchingFileVersion(ctx, parent, temporary, 64*1024*1024, proposed)
	if err != nil {
		return true, err
	}
	defer candidate.close()
	establishAnchor := func() error {
		if err := s.fixedProbe("before-capture", parent, name); err != nil {
			return err
		}
		return anchor(func(proof PublicationProof) error {
			// The domain authorization can read sibling files. It retains its
			// writer lock, and we recheck the exact prepared journal afterwards.
			releaseErr := release()
			release = nil
			if releaseErr != nil {
				return releaseErr
			}
			authErr := authorize(proof)
			var lockErr error
			release, lockErr = fixedGate(ctx, parent, true)
			return errors.Join(authErr, lockErr)
		}, true)
	}
	return true, s.commitFixedExchange(ctx, path, parent, directory, name, temporary, temporary, original, candidate,
		64*1024*1024, fence, check, capturedCheck, nil, establishAnchor, &gateOutcome)
}

func (s *Store) commitFixedExchange(ctx context.Context, path string, parent *os.Root, directory *os.File, name, slot, staging string, original, candidate *fixedInput, limit int64, fence func() error, check, capturedCheck func(*os.Root, string) error, waitForCandidate, establishAnchor func() error, observed ...*FixedOutcome) error {
	prepared := false
	defer func() {
		if waitForCandidate != nil {
			_ = waitForCandidate()
		}
		if !prepared {
			_ = removeExactHeldFile(context.Background(), parent, slot, candidate.retainedInput)
		}
	}()
	parentID, err := removalDirectoryID(parent)
	if err != nil {
		return err
	}
	journal := exchangeJournal{Format: fixedExchangeFormat, ParentID: parentID, Target: name, TargetHash: s.fixedTargetHash(path), Slot: slot, Staging: staging, Previous: original.version, Proposal: candidate.version}
	if establishAnchor != nil {
		journal.Format = fixedAnchoredExchangeFormat
	}
	marker := fixedMarker(name)
	dir, _ := splitRelative(path)
	out := FixedOutcome{Status: "pending", Target: path, RecoveryPath: relativeJoin(dir, marker), RecoveryRequired: true}
	defer func() {
		for _, target := range observed {
			if target != nil {
				*target = out
			}
		}
	}()
	initial, err := publishExchangeControl(ctx, parent, marker, func(id string) ([]byte, error) {
		journal.MarkerID = id
		return json.Marshal(journal)
	}, waitForCandidate)
	if err != nil {
		return err
	}
	prepared = true
	state := &exchangeRecovery{journal: journal, prepare: initial}
	deferred := false
	defer func() {
		if !deferred {
			state.close()
		}
	}()
	if err := directory.Sync(); err != nil {
		return fixedFailure(out, err)
	}
	if establishAnchor != nil {
		if err := establishAnchor(); err != nil {
			return fixedFailure(out, err)
		}
		if err := state.prepare.check(ctx, parent, marker, 4096); err != nil {
			return fixedFailure(out, err)
		}
	}
	if err := s.fixedProbe("exchange-prepared", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	if err := errors.Join(fence(), original.check(ctx, parent, name, limit), candidate.check(ctx, parent, slot, 64*1024*1024)); err != nil {
		return fixedFailure(out, err)
	}
	if check != nil {
		if err := check(parent, name); err != nil {
			return fixedFailure(out, err)
		}
	}
	swapErr := s.fixedProbe("exchange-attempt", parent, name)
	if swapErr == nil {
		swapErr = swapFixedNames(directory, name, slot)
	}
	if errors.Is(swapErr, fixedExchangeUnsupported) {
		// Only an unchanged, fully settled attempt can fall back. A failed
		// barrier or a foreign object still needs explicit recovery.
		if err := errors.Join(fence(), original.check(ctx, parent, name, limit), candidate.check(ctx, parent, slot, 64*1024*1024)); err != nil {
			return fixedFailure(out, err)
		}
		if journal.Format == fixedAnchoredExchangeFormat {
			// Keep ownership of the aliases while the ordinary writer acquires
			// its own recovery record. The public target still holds Previous.
			transfer, err := publishExchangeControl(ctx, parent, marker+fixedExchangeTransferSuffix, func(id string) ([]byte, error) {
				return json.Marshal(exchangeTerminal{Format: fixedExchangeTransfer, Decision: "fallback", MarkerID: id, Journal: journal})
			}, nil)
			if err != nil {
				return fixedFailure(out, err)
			}
			transfer.close()
			if err := directory.Sync(); err != nil {
				return fixedFailure(out, err)
			}
		}
		out, err = s.recoverFixedExchange(ctx, parent, path, state, false)
		if journal.Format == fixedAnchoredExchangeFormat && !out.RecoveryRequired {
			// Original prepare cleanup does not retire the distinct transfer
			// record or its staging aliases. Keep that remaining obligation.
			out.RecoveryRequired = true
			out.RecoveryPath = relativeJoin(dir, marker+fixedExchangeTransferSuffix)
			if err != nil {
				err = &FixedError{Outcome: out, Cause: err}
			}
		}
		if err != nil {
			return err
		}
		return fixedExchangeUnsupported
	}
	if swapErr != nil {
		return fixedFailure(out, swapErr)
	}
	out.Published = true
	if err := s.fixedProbe("exchange-swapped", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	if err := errors.Join(fence(), original.check(ctx, parent, slot, limit), candidate.check(ctx, parent, name, 64*1024*1024)); err != nil {
		return fixedFailure(out, err)
	}
	if capturedCheck != nil {
		if err := capturedCheck(parent, slot); err != nil {
			return fixedFailure(out, err)
		}
	}
	if err := directory.Sync(); err != nil {
		return fixedFailure(out, err)
	}
	if err := s.writeFixedExchangeDecision(ctx, parent, directory, state, "committed"); err != nil {
		if state.terminal != nil && state.terminal.check(context.Background(), parent, fixedCleanupMarker(marker), 4096) == nil {
			out.Status, out.Committed = "committed-durability-unconfirmed", true
		}
		return fixedFailure(out, err)
	}
	out.Status, out.Committed, out.Durable = "committed-cleanup-required", true, true
	if err := s.fixedProbe("exchange-terminal", parent, name); err != nil {
		return fixedFailure(out, err)
	}
	if staging != "" {
		// Keep the recovery record until the live writer can retire its proof.
		return nil
	}
	if batch, ok := ctx.Value(exchangeCleanupBatchKey{}).(*[]deferredExchangeCleanup); ok {
		*batch = append(*batch, deferredExchangeCleanup{path: path, state: state, outcome: out})
		deferred = true
		return nil
	}
	out, err = s.finishFixedExchange(ctx, parent, directory, path, state, out, false)
	return err
}

// FinalizePrivateExchange verifies the writer's committed proposal and retires
// its staging together with the recovery record. A false result leaves normal
// publication cleanup to the caller.
func (s *Store) FinalizePrivateExchange(ctx context.Context, proof PublicationProof, check func() error) (handled bool, returned error) {
	gateOutcome := FixedOutcome{Target: proof.Path}
	defer func() { _, returned = projectFixedGateOutcome(gateOutcome, returned) }()
	if runtime.GOOS != "darwin" {
		return false, nil
	}
	if err := validatePublication(proof, s); err != nil {
		return true, err
	}
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return true, err
	}
	defer parent.Close()
	fence, closeFence, err := s.fixedRecoveryFence(ctx, proof.Path, parent)
	if err != nil {
		return true, err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return true, err
	}
	defer func() {
		if release != nil {
			returned = mergeCompletion(returned, release())
		}
	}()
	dir, _ := splitRelative(proof.Path)
	state, err := s.readFixedExchangeRecord(ctx, parent, dir, fixedMarker(name))
	if err == nil && state == nil {
		if err := fixedGuard(parent, name); err != nil {
			return true, err
		}
		state, err = s.readFixedExchangeRecord(ctx, parent, dir, fixedMarker(name)+fixedExchangeTransferSuffix)
	}
	if err != nil || state == nil {
		return err != nil, err
	}
	defer state.close()
	j := state.journal
	_, staging := splitRelative(proof.Temporary)
	_, anchor := splitRelative(proof.Anchor)
	if state.decision != "committed" || j.Staging != staging || exchangeStagingAnchor(staging) != anchor ||
		j.ParentID != proof.ParentID || j.Proposal != publicationVersion(proof) {
		return true, ErrFixedConflict
	}
	out := FixedOutcome{Status: "committed-cleanup-required", Target: proof.Path, RecoveryPath: relativeJoin(dir, state.recoveryName()),
		Published: true, Committed: true, Durable: true, RecoveryRequired: true}
	gateOutcome = out
	// Retain the public inode through cleanup so that a same-byte replacement
	// cannot appear to be the original after the staging links are removed.
	current, err := selectMatchingFileVersion(ctx, parent, name, 64*1024*1024, j.Proposal)
	if err != nil {
		return true, err
	}
	defer current.close()
	if err := current.check(ctx, parent, anchor, 64*1024*1024); err != nil {
		return true, fixedFailure(out, err)
	}
	directory, err := parent.Open(".")
	if err != nil {
		return true, fixedFailure(out, err)
	}
	defer directory.Close()
	out, err = s.finishFixedExchange(ctx, parent, directory, proof.Path, state, out, true)
	gateOutcome = out
	if err != nil {
		return true, err
	}
	releaseErr := release()
	release = nil
	if releaseErr != nil {
		return true, releaseErr
	}
	if check != nil {
		if err := check(); err != nil {
			return true, err
		}
	}
	if err := fence(); err != nil {
		return true, err
	}
	if err := current.check(ctx, parent, name, 64*1024*1024); err != nil {
		return true, err
	}
	return true, fence()
}

func exchangeTemporary(prefix string) (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(nonce[:]), nil
}

// When flush is false, the caller must sync the retained private file
// successfully before publishing any fixed name.
func writeBoundExchangeInput(ctx context.Context, parent *os.Root, name string, bind func(string) ([]byte, error), flush bool) (*fixedInput, error) {
	file, err := createPrivateFile(ctx, parent, name, os.O_RDWR|os.O_EXCL|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	id, err := publicationHandleID(file)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep && checkNamedHeldFile(parent, name, file, id) == nil {
			_ = removeHeldPublication(parent, name, file, id)
		}
	}()
	raw, err := bind(id)
	if err != nil {
		return nil, err
	}
	if _, err = file.Write(raw); err != nil {
		return nil, err
	}
	if flush {
		if err = file.Sync(); err != nil {
			return nil, err
		}
	}
	selected, err := selectMatchingFileVersion(ctx, parent, name, 64*1024*1024, fixedVersion{ID: id, SHA: contentDigest(raw), Mode: 0600})
	keep = err == nil
	return selected, err
}

func publishExchangeControl(ctx context.Context, parent *os.Root, name string, bind func(string) ([]byte, error), waitForCandidate func() error) (*fixedInput, error) {
	temp, err := exchangeTemporary(".tenetora-write-")
	if err != nil {
		return nil, err
	}
	selected, err := writeBoundExchangeInput(ctx, parent, temp, func(id string) ([]byte, error) {
		raw, err := bind(id)
		return append(raw, '\n'), err
	}, true)
	if err != nil {
		return nil, err
	}
	if waitForCandidate != nil {
		err = waitForCandidate()
	}
	if err == nil {
		err = namespaceFileVersion(ctx, parent, parent, temp, name, selected, false)
	}
	if err != nil {
		_ = removeExactHeldFile(context.Background(), parent, temp, selected.retainedInput)
		selected.close()
		return nil, err
	}
	return selected, nil
}

func (s *Store) writeFixedExchangeDecision(ctx context.Context, parent *os.Root, directory *os.File, state *exchangeRecovery, decision string) error {
	selected, err := publishExchangeControl(ctx, parent, fixedCleanupMarker(fixedMarker(state.journal.Target)), func(id string) ([]byte, error) {
		return json.Marshal(exchangeTerminal{Format: fixedExchangeTerminal, Decision: decision, MarkerID: id, Journal: state.journal})
	}, nil)
	if err != nil {
		return err
	}
	state.decision, state.terminal = decision, selected
	return directory.Sync()
}

func (s *Store) prepareFixedExchangeCleanup(ctx context.Context, parent *os.Root, path string, state *exchangeRecovery, out FixedOutcome, retiringStaging bool) (retireOutput, checkOutput, closeOutput func() error, returned error) {
	fail := func(err error) (func() error, func() error, func() error, error) {
		return nil, nil, nil, fixedFailure(out, err)
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return fail(err)
	}
	// Successful preparation transfers this owner with the returned closures.
	// Every failing preparation closes it here instead.
	defer func() {
		if returned != nil {
			returned = mergeCompletion(returned, closeFence())
		}
	}()
	j := state.journal
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != j.ParentID {
		return fail(errors.Join(ErrChanged, err))
	}
	public, retired := j.Previous, j.Proposal
	if state.decision == "committed" {
		public, retired = j.Proposal, j.Previous
	}
	marker := fixedMarker(j.Target)
	final := fixedCleanupMarker(marker)
	if state.transfer {
		final = marker + fixedExchangeTransferSuffix
		retired = j.Proposal
	}
	verify := func() error {
		return errors.Join(fence(), matchFileVersionAt(ctx, parent, j.Target, public, 64*1024*1024), state.terminal.check(ctx, parent, final, 4096))
	}
	if err := verify(); err != nil {
		return fail(err)
	}
	if state.prepare != nil {
		if err := state.prepare.check(ctx, parent, marker, 4096); err != nil {
			return fail(err)
		}
	}
	type cleanupFile struct {
		name    string
		version fixedVersion
		held    *fixedInput
	}
	var files []cleanupFile
	if j.Format != fixedAnchoredExchangeFormat || retiringStaging {
		files = append(files, cleanupFile{name: j.Slot, version: retired})
	}
	if retiringStaging && j.Staging != "" {
		if j.Format != fixedAnchoredExchangeFormat {
			files = append(files, cleanupFile{name: j.Staging, version: j.Proposal})
		}
		files = append(files, cleanupFile{name: exchangeStagingAnchor(j.Staging), version: j.Proposal})
	}
	for i := range files {
		file := &files[i]
		file.held, err = selectMatchingFileVersion(ctx, parent, file.name, 64*1024*1024, file.version)
		if err != nil && !recoveryFileMissing(err) {
			return fail(err)
		}
		defer file.held.close()
	}
	for _, file := range files {
		if file.held != nil {
			if err := removeExactHeldFile(ctx, parent, file.name, file.held.retainedInput); err != nil {
				return fail(err)
			}
		}
	}
	if state.prepare != nil {
		if err := removeExactHeldFile(ctx, parent, marker, state.prepare.retainedInput); err != nil {
			return fail(err)
		}
	}
	if err := s.fixedProbe("exchange-before-slot-sync", parent, j.Target); err != nil {
		return fail(err)
	}
	retire := func() error {
		if err := s.fixedProbe("exchange-cleaned", parent, j.Target); err != nil {
			return err
		}
		if err := verify(); err != nil {
			return err
		}
		return removeExactHeldFile(ctx, parent, final, state.terminal.retainedInput)
	}
	check := func() error {
		return errors.Join(fence(), matchFileVersionAt(ctx, parent, j.Target, public, 64*1024*1024))
	}
	return retire, check, closeFence, nil
}

func (s *Store) finishFixedExchange(ctx context.Context, parent *os.Root, directory *os.File, path string, state *exchangeRecovery, out FixedOutcome, retiringStaging bool) (result FixedOutcome, returned error) {
	retire, check, closeSelection, err := s.prepareFixedExchangeCleanup(ctx, parent, path, state, out, retiringStaging)
	if err != nil {
		return out, err
	}
	defer func() { returned = mergeCompletion(returned, closeSelection()) }()
	if err = directory.Sync(); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = retire(); err != nil {
		return out, fixedFailure(out, err)
	}
	if err = directory.Sync(); err != nil {
		return out, fixedFailure(out, err)
	}
	out.RecoveryRequired, out.RecoveryPath = false, ""
	if err = check(); err != nil {
		return out, &FixedError{out, err}
	}
	return out, nil
}

func recoveryFileMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrChanged)
}

func exchangeStagingAnchor(staging string) string {
	return ".tenetora-init-pub-" + strings.TrimPrefix(staging, ".tenetora-write-")
}

// readFixedExchangeRecord recognizes only the canonical pending spelling and
// its matching cleanup record. The ordinary directory form uses its own wire.
func (s *Store) readFixedExchangeRecord(ctx context.Context, parent *os.Root, dir, recordName string) (_ *exchangeRecovery, returned error) {
	if marker, ok := strings.CutSuffix(recordName, fixedExchangeTransferSuffix); ok {
		return s.readFixedExchangeTransfer(ctx, parent, dir, marker)
	}
	if len(recordName) != len(fixedPrefix)+32 {
		return nil, nil
	}
	state := &exchangeRecovery{}
	defer func() {
		if returned != nil {
			state.close()
		}
	}()
	if info, err := parent.Lstat(recordName); err == nil {
		if info.IsDir() && !redirected(info) {
			return nil, nil
		}
		if !info.Mode().IsRegular() || redirected(info) {
			return nil, ErrFixedConflict
		}
		raw, held, err := selectFileVersionAt(ctx, parent, recordName, 4096)
		if err != nil {
			return nil, err
		}
		state.prepare = held
		fields := []string{"format", "parent_id", "marker_id", "target", "target_hash", "slot", "previous", "proposal"}
		if err := strictjson.Decode(raw, &state.journal); err != nil {
			return nil, ErrFixedConflict
		}
		if state.journal.Staging != "" {
			fields = append(fields, "staging")
		}
		if held.version.Mode != 0600 || strictjson.DecodeFields(raw, &state.journal, fields...) != nil || state.journal.MarkerID != held.version.ID {
			return nil, ErrFixedConflict
		}
	} else if !recoveryFileMissing(err) {
		return nil, err
	}
	final := fixedCleanupMarker(recordName)
	raw, held, err := selectFileVersionAt(ctx, parent, final, 16384)
	if err != nil && !recoveryFileMissing(err) {
		return nil, err
	}
	if err == nil {
		state.terminal = held
		var terminal exchangeTerminal
		decodeErr := strictjson.DecodeFields(raw, &terminal, "format", "decision", "marker_id", "journal")
		if state.prepare == nil && (decodeErr != nil || terminal.Format != fixedExchangeTerminal) {
			state.close()
			return nil, nil // Ordinary receipt-only cleanup.
		}
		if held.version.Mode != 0600 || decodeErr != nil || terminal.Format != fixedExchangeTerminal || terminal.MarkerID != held.version.ID ||
			terminal.Decision != "committed" && terminal.Decision != "aborted" || state.prepare != nil && terminal.Journal != state.journal {
			return nil, ErrFixedConflict
		}
		state.journal, state.decision = terminal.Journal, terminal.Decision
	}
	if state.prepare == nil && state.terminal == nil {
		return nil, nil
	}
	if err := s.validateFixedExchangeJournal(parent, dir, recordName, state.journal); err != nil {
		return nil, err
	}
	return state, nil
}

func (s *Store) validateFixedExchangeJournal(parent *os.Root, dir, recordName string, j exchangeJournal) error {
	valid := func(value fixedVersion) bool {
		return removalDirectoryPattern.MatchString(value.ID) && removalDigest.MatchString(value.SHA) &&
			value.Mode == 0600 && value.NativeProfile == "" && value.Generation == ""
	}
	parentID, err := removalDirectoryID(parent)
	validStaging := j.Staging == "" || (publicationTemporary.MatchString(j.Staging) &&
		j.Target != j.Staging && j.Target != exchangeStagingAnchor(j.Staging))
	validSlot := j.Format == fixedExchangeFormat && fixedExchangeSlot.MatchString(j.Slot) ||
		j.Format == fixedAnchoredExchangeFormat && j.Staging != "" && j.Staging == j.Slot
	if err != nil || !validSlot || j.ParentID != parentID || j.Previous.ID == j.Proposal.ID ||
		ValidateComponent(j.Target) != nil || fixedMarker(j.Target) != recordName ||
		!validStaging ||
		j.TargetHash != s.fixedTargetHash(relativeJoin(dir, j.Target)) || !valid(j.Previous) || !valid(j.Proposal) {
		return errors.Join(ErrFixedConflict, err)
	}
	return nil
}

func (s *Store) readFixedExchangeTransfer(ctx context.Context, parent *os.Root, dir, marker string) (_ *exchangeRecovery, returned error) {
	raw, held, err := selectFileVersionAt(ctx, parent, marker+fixedExchangeTransferSuffix, 4096)
	if recoveryFileMissing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if returned != nil {
			held.close()
		}
	}()
	var transfer exchangeTerminal
	if held.version.Mode != 0600 || strictjson.DecodeFields(raw, &transfer, "format", "decision", "marker_id", "journal") != nil ||
		transfer.Format != fixedExchangeTransfer || transfer.Decision != "fallback" || transfer.MarkerID != held.version.ID ||
		transfer.Journal.Format != fixedAnchoredExchangeFormat {
		return nil, ErrFixedConflict
	}
	j := transfer.Journal
	if err := s.validateFixedExchangeJournal(parent, dir, marker, j); err != nil {
		return nil, err
	}
	decision := "committed"
	if err := matchFileVersionAt(ctx, parent, j.Target, j.Proposal, 64*1024*1024); err != nil {
		decision = "aborted"
		if err := matchFileVersionAt(ctx, parent, j.Target, j.Previous, 64*1024*1024); err != nil {
			return nil, err
		}
	}
	return &exchangeRecovery{journal: j, terminal: held, decision: decision, transfer: true}, nil
}

func (s *Store) recoverFixedExchange(ctx context.Context, parent *os.Root, path string, state *exchangeRecovery, retiringStaging bool) (result FixedOutcome, returned error) {
	j := state.journal
	dir, _ := splitRelative(path)
	out := FixedOutcome{Status: "pending", Target: path, RecoveryPath: relativeJoin(dir, state.recoveryName()), RecoveryRequired: true}
	if state.decision == "committed" && !state.transfer {
		out.Status, out.Published, out.Committed = "committed-durability-unconfirmed", true, true
	}
	fail := func(err error) (FixedOutcome, error) { return out, fixedFailure(out, err) }
	directory, err := parent.Open(".")
	if err != nil {
		return fail(err)
	}
	defer directory.Close()
	if !supportsFixedExchange(directory) {
		return fail(ErrFixedConflict)
	}
	fence, closeFence, err := s.fixedRecoveryFence(ctx, path, parent)
	if err != nil {
		return fail(err)
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	if state.decision == "" {
		exact := func(previous, proposal fixedVersion) error {
			return errors.Join(fence(), state.prepare.check(ctx, parent, fixedMarker(j.Target), 4096),
				matchFileVersionAt(ctx, parent, j.Target, previous, 64*1024*1024),
				matchFileVersionAt(ctx, parent, j.Slot, proposal, 64*1024*1024))
		}
		if err := exact(j.Previous, j.Proposal); err != nil {
			if err := exact(j.Proposal, j.Previous); err != nil {
				return fail(err)
			}
			if err := swapFixedNames(directory, j.Target, j.Slot); err != nil {
				return fail(err)
			}
			if err := s.fixedProbe("exchange-reversed", parent, j.Target); err != nil {
				return fail(err)
			}
		}
		// A prior recovery may have reversed the exchange without flushing it.
		if err := exact(j.Previous, j.Proposal); err != nil {
			return fail(err)
		}
		if err := directory.Sync(); err != nil {
			return fail(err)
		}
		if err := s.fixedProbe("exchange-restoration-synced", parent, j.Target); err != nil {
			return fail(err)
		}
		if err := s.writeFixedExchangeDecision(ctx, parent, directory, state, "aborted"); err != nil {
			return fail(err)
		}
	} else {
		if err := fence(); err != nil {
			return fail(err)
		}
		if err := syncHeldPublication(state.terminal.file); err != nil {
			return fail(err)
		}
		if err := directory.Sync(); err != nil {
			return fail(err)
		}
	}
	out.Status = "restored-previous"
	if state.transfer {
		// This receipt identifies aliases only. The ordinary transaction,
		// when present, supplies any authenticated commit outcome.
		out.Status = "fallback-cleaned"
	} else if state.decision == "committed" {
		out.Status, out.Published, out.Committed, out.Durable = "recovered-committed", true, true, true
	}
	return s.finishFixedExchange(ctx, parent, directory, path, state, out, retiringStaging)
}

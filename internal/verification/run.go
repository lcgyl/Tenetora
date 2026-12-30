// Package verification connects an explicit process execution to new Go
// receipts with exact scoped source and retained observed journal bindings.
package verification

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/evidence"
	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/project"
	"github.com/lcgyl/tenetora/internal/runlog"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const latestPath = project.StateDirectory + "/last-verification.json"
const lockPath = project.StateDirectory + "/.verification.lock"

type latest struct {
	Version int    `json:"version"`
	Status  string `json:"status"`
	RunID   string `json:"run_id"`
	SHA256  string `json:"sha256"`
}

type Result struct {
	Status              string               `json:"status"`
	ProcessStatus       string               `json:"process_status,omitempty"`
	ExitCode            int                  `json:"exit_code"`
	TimedOut            bool                 `json:"timed_out"`
	StartupError        bool                 `json:"startup_error"`
	ProcessTreeClean    bool                 `json:"process_tree_clean"`
	ExecutionReceipt    string               `json:"execution_receipt"`
	ExecutionAssurance  string               `json:"execution_assurance"`
	RunID               string               `json:"execution_run_id"`
	Scope               []string             `json:"verification_scope"`
	Logs                runlog.Pair          `json:"logs"`
	EvidenceAvailable   bool                 `json:"evidence_available"`
	Reason              string               `json:"reason"`
	DurationMS          int64                `json:"duration_ms"`
	Limitations         []string             `json:"limitations"`
	Publication         *safeio.FixedOutcome `json:"publication,omitempty"`
	ActivationCommitted bool                 `json:"activation_committed,omitempty"`
	HistoryCommitted    bool                 `json:"history_committed,omitempty"`
	HistoryDurable      bool                 `json:"history_durable,omitempty"`
}

func writeLatestLoaded(ctx context.Context, store *safeio.Store, previous string, raw []byte) error {
	if previous == "" {
		return store.PublishNewContext(ctx, latestPath, raw)
	}
	return store.ReplaceIfDigest(ctx, latestPath, previous, raw, strictjson.MaxBytes)
}

func open(root string) (*safeio.Store, string, error) {
	canonical, err := filepath.Abs(root)
	if err != nil {
		return nil, "", err
	}
	canonical, err = filepath.EvalSymlinks(canonical)
	if err != nil {
		return nil, "", err
	}
	store, err := safeio.Open(canonical)
	if err != nil {
		return nil, "", err
	}
	kind, err := store.EntryKind(".tenetora")
	if err != nil || !kind.IsDir() {
		store.Close()
		return nil, "", errors.New("project governance is missing or unsafe")
	}
	return store, canonical, nil
}

func ensureMarker(store *safeio.Store) error {
	return stateformat.Ensure(store)
}

func Execute(ctx context.Context, root, owner string, argv []string, timeout time.Duration, stdin io.Reader) (Result, error) {
	return ExecuteScoped(ctx, root, owner, argv, nil, timeout, stdin)
}

// ExecuteScoped binds an explicit check to source scope without changing its
// working directory or guessing which files the command actually exercises.
func ExecuteScoped(ctx context.Context, root, owner string, argv, scopes []string, timeout time.Duration, stdin io.Reader) (Result, error) {
	return executeScopedWithCheckpoint(ctx, root, owner, argv, scopes, timeout, stdin, nil)
}

func executeScopedWithCheckpoint(ctx context.Context, root, owner string, argv, scopes []string, timeout time.Duration, stdin io.Reader, afterActivation func() error) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := executionSupported(); err != nil {
		return Result{}, err
	}
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@+/-]{3,127}$`).MatchString(owner) {
		return Result{}, errors.New("valid explicit owner identity is required")
	}
	commandHash, err := evidence.CommandDigest(argv)
	if err != nil {
		return Result{}, err
	}
	if timeout <= 0 || timeout > 24*time.Hour {
		return Result{}, errors.New("verification timeout must be within 0–86400 seconds")
	}
	scopes, err = source.NormalizeContentScope(scopes)
	if err != nil {
		return Result{}, err
	}
	environment := source.RepositoryEnv()
	logPolicy, err := runlog.NewPolicy(environment)
	if err != nil {
		return Result{}, err
	}
	store, canonical, err := open(root)
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return Result{}, err
	}
	defer release()
	if _, err := store.RecoverFixed(ctx, latestPath); err != nil {
		return Result{}, err
	}
	previousLatest := ""
	if raw, err := store.ReadFile(latestPath, strictjson.MaxBytes); err == nil {
		sum := sha256.Sum256(raw)
		previousLatest = hex.EncodeToString(sum[:])
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Result{}, err
	}
	before, err := source.CaptureWorktreeContext(ctx, canonical, scopes, nil)
	if err != nil {
		return Result{}, err
	}
	sourceRaw, err := source.EncodeContent(before)
	if err != nil {
		return Result{}, err
	}
	sourceDigest := sha256.Sum256(sourceRaw)
	if err := ensureMarker(store); err != nil {
		return Result{}, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Result{}, err
	}
	runID := "vrg-" + hex.EncodeToString(nonce[:])
	// Publish the immutable source before exposing a pending start. Readers
	// must be able to authenticate its scope even if the process never ends.
	if err := store.PublishNew(project.StateDirectory+"/verification-runs/"+runID+"/source.json", sourceRaw); err != nil {
		return Result{}, err
	}
	running, _ := json.Marshal(latest{Version: 1, Status: "running", RunID: runID})
	if err := writeLatestLoaded(ctx, store, previousLatest, running); err != nil {
		return Result{}, err
	}
	startData, _ := json.Marshal(StartEvent{RunID: runID, Command: commandHash, Scope: before.Scope, Source: hex.EncodeToString(sourceDigest[:])})
	if _, err := history.Append(ctx, store, owner, "", "verification-start", startData); err != nil {
		return Result{}, err
	}
	processStarted := time.Now()
	started := processStarted.UTC()
	processContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(processContext, argv[0], argv[1:]...)
	command.Dir, command.Env, command.Stdin = canonical, environment, stdin
	stdoutLog, stderrLog := logPolicy.Capture(), logPolicy.Capture()
	command.Stdout, command.Stderr = stdoutLog, stderrLog
	control, processErr := runPreparedProcess(processContext, command)
	treeClean, treeErr := control.finish(processContext.Err() != nil)
	finished := time.Now().UTC()
	durationMS := time.Since(processStarted).Milliseconds()
	startupError := processStartupFailed(command, processErr)
	if startupError {
		stderrLog.Write([]byte(processErr.Error()))
	}
	exitCode := 0
	if command.ProcessState != nil {
		exitCode = command.ProcessState.ExitCode()
	} else if processErr != nil {
		exitCode = -1
	}
	timedOut := errors.Is(processContext.Err(), context.DeadlineExceeded)
	processStatus := "failed"
	if startupError {
		processStatus = "not-started"
	} else if processErr == nil && processContext.Err() == nil && treeClean && treeErr == nil {
		processStatus = "passed"
	}
	if processContext.Err() != nil && exitCode == 0 {
		exitCode = -1
	}
	result := Result{Status: "error", ProcessStatus: processStatus, ExitCode: exitCode, TimedOut: timedOut, StartupError: startupError, ProcessTreeClean: treeClean && treeErr == nil, DurationMS: durationMS, RunID: runID, ExecutionAssurance: "observed", Scope: before.Scope, Reason: "postprocess-incomplete", Limitations: []string{"declared-scope-is-not-proof-of-test-coverage", "independent-streams-no-cross-stream-order-guarantee", "process-result-only-not-a-completion-proof"}}
	postprocessFailure := func(reason string, cause error) (Result, error) {
		if errors.Is(ctx.Err(), context.Canceled) && errors.Is(cause, context.Canceled) {
			reason = "cancelled"
			if !result.ProcessTreeClean {
				reason = "process-tree-not-clean"
			}
		}
		result.Status, result.ProcessStatus, result.Reason = "error", processStatus, reason
		result.EvidenceAvailable = false
		if outcome, ok := safeio.FixedOutcomeFromError(cause); ok {
			result.Publication = &outcome
		}
		return result, cause
	}
	if err := ctx.Err(); err != nil {
		return postprocessFailure("postprocess-incomplete", err)
	}
	after, err := source.CaptureWorktreeContext(ctx, canonical, before.Scope, before.KnownPaths())
	if err != nil {
		return postprocessFailure("source-inventory-error", err)
	} // Running marker remains fail-closed.
	status := "failed"
	if processErr == nil && processContext.Err() == nil && before.Fingerprint == after.Fingerprint && treeClean && treeErr == nil {
		status = "passed"
	}
	// Cancellation has no pass-shaped receipt, even when the command exits zero
	// while handling the cancellation signal.
	reason := "exit-code"
	switch {
	case before.Fingerprint != after.Fingerprint:
		reason = "source-changed"
	case timedOut:
		reason = "timeout"
	case startupError:
		reason = "startup-error"
	case !treeClean || treeErr != nil:
		reason = "process-tree-not-clean"
	case errors.Is(processContext.Err(), context.Canceled):
		reason = "cancelled"
	}
	logs, err := runlog.Publish(ctx, store, runID, logPolicy, stdoutLog, stderrLog)
	result.Logs = logs
	if err != nil {
		return postprocessFailure("log-publication-error", err)
	}
	body := evidence.Body{Version: 3, RunID: runID, RootFingerprint: store.Fingerprint(), OwnerID: owner,
		CommandSHA256: commandHash, SourceFingerprint: before.Fingerprint, SourceAfterFingerprint: after.Fingerprint, SourceSnapshotSHA256: hex.EncodeToString(sourceDigest[:]),
		StartedAt: started, FinishedAt: finished, ExpiresAt: finished.Add(24 * time.Hour),
		ExitCode: exitCode, TimedOut: timedOut, StartupError: startupError, ProcessTreeClean: treeClean && treeErr == nil, Status: status, Logs: logs}
	raw, err := evidence.Encode(body)
	if err != nil {
		return postprocessFailure("receipt-encoding-error", err)
	}
	path := project.StateDirectory + "/verification-runs/" + runID + "/receipt.json"
	if err := store.PublishNew(path, raw); err != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(err); ok && outcome.Committed {
			result.ExecutionReceipt = path
		}
		return postprocessFailure("receipt-publication-error", err)
	}
	result.ExecutionReceipt = path
	sum := sha256.Sum256(raw)
	resultData, _ := json.Marshal(ExecutionEvent{RunID: runID, Receipt: hex.EncodeToString(sum[:]), Status: status, Exit: exitCode, Scope: before.Scope})
	// Record the observed result before activating latest evidence. Failure
	// leaves latest in running state and cannot reuse an earlier success.
	if event, err := history.Append(ctx, store, owner, "", "verification-execution", resultData); err != nil {
		if outcome, ok := history.AppendOutcomeFromError(err); ok && outcome.Committed && event.Body.EventID != "" {
			result.HistoryCommitted, result.HistoryDurable = true, outcome.Durable
		}
		return postprocessFailure("execution-history-error", err)
	}
	result.HistoryCommitted, result.HistoryDurable = true, true
	committed, _ := json.Marshal(latest{Version: 1, Status: "committed", RunID: runID, SHA256: hex.EncodeToString(sum[:])})
	result.Status, result.ProcessStatus, result.Reason = status, "", reason
	runningSHA := sha256.Sum256(running)
	if err := writeLatestLoaded(ctx, store, hex.EncodeToString(runningSHA[:]), committed); err != nil {
		if outcome, ok := safeio.FixedOutcomeFromError(err); ok {
			result.Publication = &outcome
			result.ActivationCommitted = outcome.Committed
		}
		return postprocessFailure("activation-publication-error", err)
	}
	result.ActivationCommitted = true
	if afterActivation != nil {
		if err := afterActivation(); err != nil {
			return postprocessFailure("post-activation-error", err)
		}
	}
	if err := runlog.ValidateFiles(ctx, store, runID, logs); err != nil {
		return postprocessFailure("log-validation-error", err)
	}
	result.EvidenceAvailable = true
	return result, nil
}

// Check reads only the latest exact observed receipt on unchanged source. It
// never executes a check, creates state, repairs a marker, or trusts Python.
type Observed struct {
	Body           evidence.Body
	Source         source.ContentSnapshot
	ReceiptSHA256  string
	OriginEventID  string
	OriginSequence uint64
}

func Check(ctx context.Context, root, owner, path string) (evidence.Body, error) {
	result, err := readObserved(ctx, root, owner, path, true)
	return result.Body, err
}

// ReadObserved validates a retained process result and its original source.
// Consumers must separately apply later overlapping failure/pending ordering.
func ReadObserved(ctx context.Context, root, owner, path string) (Observed, error) {
	return readObserved(ctx, root, owner, path, false)
}

func readObserved(ctx context.Context, root, owner, path string, latestOnly bool) (Observed, error) {
	store, canonical, err := open(root)
	if err != nil {
		return Observed{}, err
	}
	defer store.Close()
	if _, err := store.EntryKind(project.StateDirectory + "/.verification.lock"); err != nil {
		return Observed{}, errors.New("new Go verification evidence is missing; reinstall and verify with Go")
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return Observed{}, err
	}
	defer release()
	journal, err := history.ReadRetained(ctx, store)
	if err != nil {
		return Observed{}, err
	}
	return observedSnapshot(ctx, store, canonical, owner, path, journal, latestOnly)
}

// ReadObservedSnapshot uses the caller-owned retained snapshot without
// reacquiring verification/history locks. The completion transaction owns the
// history lock; immutable receipt/source files remain independently validated.
func ReadObservedSnapshot(ctx context.Context, store *safeio.Store, root, owner, path string, journal history.Snapshot) (Observed, error) {
	return observedSnapshot(ctx, store, root, owner, path, journal, false)
}

func observedSnapshot(ctx context.Context, store *safeio.Store, canonical, owner, path string, journal history.Snapshot, latestOnly bool) (Observed, error) {
	return observedSnapshotWithCheckpoint(ctx, store, canonical, owner, path, journal, latestOnly, nil)
}

func observedSnapshotWithCheckpoint(ctx context.Context, store *safeio.Store, canonical, owner, path string, journal history.Snapshot, latestOnly bool, beforeReturn func() error) (Observed, error) {
	return observedSnapshotMode(ctx, store, canonical, owner, path, journal, latestOnly, true, beforeReturn)
}

// ReadObservedFactsSnapshot validates original execution/source/log facts for
// advisory planning. It deliberately makes no current-source/reusable-proof
// claim. All proof/claim consumers continue through the fresh reader above.
func ReadObservedFactsSnapshot(ctx context.Context, store *safeio.Store, root, owner, path string, journal history.Snapshot) (Observed, error) {
	return observedSnapshotMode(ctx, store, root, owner, path, journal, false, false, nil)
}

// ReadObservedHistoricalFactsSnapshot observes retained execution facts only.
// It never makes a current-source, current-time or reusable-proof claim.
func ReadObservedHistoricalFactsSnapshot(ctx context.Context, store *safeio.Store, root, owner, path string, journal history.Snapshot) (Observed, error) {
	if err := ctx.Err(); err != nil {
		return Observed{}, err
	}
	if store == nil {
		return Observed{}, errors.New("historical execution facts require an explicitly selected store")
	}
	return observedSnapshotReadMode(ctx, store, root, owner, path, journal, false, false, true, nil)
}

func observedSnapshotMode(ctx context.Context, store *safeio.Store, canonical, owner, path string, journal history.Snapshot, latestOnly, fresh bool, beforeReturn func() error) (Observed, error) {
	return observedSnapshotReadMode(ctx, store, canonical, owner, path, journal, latestOnly, fresh, false, beforeReturn)
}

func observedSnapshotReadMode(ctx context.Context, store *safeio.Store, canonical, owner, path string, journal history.Snapshot, latestOnly, fresh, historical bool, beforeReturn func() error) (Observed, error) {
	markerBytes, err := store.ReadFile(project.StateDirectory+"/format.json", strictjson.MaxBytes)
	if err != nil {
		return Observed{}, err
	}
	var marker project.Marker
	if err := strictjson.DecodeFields(markerBytes, &marker, "format", "version", "root_fingerprint"); err != nil || marker.Format != project.StateFormat || marker.Version != 1 || marker.RootFingerprint != store.Fingerprint() {
		return Observed{}, errors.New("Go state marker is invalid or belongs to another project")
	}
	if !strings.HasPrefix(path, project.StateDirectory+"/verification-runs/") || !strings.HasSuffix(path, "/receipt.json") {
		return Observed{}, evidence.ErrLegacy
	}
	raw, err := store.ReadFile(path, strictjson.MaxBytes)
	if err != nil {
		return Observed{}, err
	}
	body, err := evidence.Decode(raw)
	if err != nil {
		return Observed{}, err
	}
	if err := runlog.ValidateFiles(ctx, store, body.RunID, body.Logs); err != nil {
		return Observed{}, err
	}
	if path != project.StateDirectory+"/verification-runs/"+body.RunID+"/receipt.json" {
		return Observed{}, errors.New("receipt locator does not match its run")
	}
	sourceRaw, err := store.ReadFile(project.StateDirectory+"/verification-runs/"+body.RunID+"/source.json", strictjson.MaxBytes)
	if err != nil {
		return Observed{}, err
	}
	sourceDigest := sha256.Sum256(sourceRaw)
	if hex.EncodeToString(sourceDigest[:]) != body.SourceSnapshotSHA256 {
		return Observed{}, errors.New("observed source snapshot changed")
	}
	before, err := source.DecodeContent(sourceRaw)
	if err != nil {
		return Observed{}, err
	}
	if before.ProjectSHA256 != store.Fingerprint() || before.Fingerprint != body.SourceFingerprint {
		return Observed{}, errors.New("observed source snapshot has a different root or digest")
	}
	currentFingerprint := before.Fingerprint
	if fresh {
		current, err := source.CaptureWorktreeContext(ctx, canonical, before.Scope, before.KnownPaths())
		if err != nil {
			return Observed{}, err
		}
		currentFingerprint = current.Fingerprint
		if currentFingerprint != before.Fingerprint && contentSnapshotAllowsNestedPointerAdvance(before, current) {
			// The child HEAD is authenticated by the current parent gitlink and
			// clean-child inspection. Verification reuse follows the child
			// content snapshot, so a commit that records an already observed
			// deletion does not invalidate an otherwise identical receipt.
			currentFingerprint = before.Fingerprint
		}
	}
	if historical {
		// Decode above already validates exact wire fields, intervals, result
		// consistency and log metadata. Historical observation still binds the
		// independently selected store/owner/authenticated source, but expiry
		// and pass/fail eligibility belong to the consumer's explicit clock.
		if body.RootFingerprint != store.Fingerprint() || body.OwnerID != owner || body.SourceFingerprint != before.Fingerprint {
			return Observed{}, errors.New("historical receipt belongs to another root, owner or authenticated source")
		}
	} else {
		body, err = evidence.Validate(raw, evidence.Context{RootFingerprint: store.Fingerprint(), OwnerID: owner, SourceFingerprint: currentFingerprint, Now: time.Now().UTC()})
		if err != nil {
			return Observed{}, err
		}
	}
	sum := sha256.Sum256(raw)
	receiptHash := hex.EncodeToString(sum[:])
	if latestOnly {
		index, err := store.ReadFile(latestPath, strictjson.MaxBytes)
		if err != nil {
			return Observed{}, err
		}
		var last latest
		if err := strictjson.DecodeFields(index, &last, "version", "status", "run_id", "sha256"); err != nil {
			return Observed{}, err
		}
		if last.Version != 1 || last.Status != "committed" || last.RunID != body.RunID || last.SHA256 != receiptHash {
			return Observed{}, errors.New("verification is pending, superseded or inconsistent")
		}
	}
	var origin history.Event
	var startSequence, lastVerification uint64
	starts, results := 0, 0
	for _, event := range journal.Events {
		if err := ctx.Err(); err != nil {
			return Observed{}, err
		}
		if event.Body.Kind != "verification-start" && event.Body.Kind != "verification-execution" {
			continue
		}
		lastVerification = event.Body.Sequence
		var run, command, receipt, status string
		var exit int
		var scopes []string
		if event.Body.Kind == "verification-start" {
			value, err := DecodeStartEvent(event.Body.Data)
			if err != nil {
				return Observed{}, err
			}
			run, command = value.RunID, value.Command
			scopes = value.Scope
		} else {
			value, err := DecodeExecutionEvent(event.Body.Data)
			if err != nil {
				return Observed{}, err
			}
			run, receipt, status, exit = value.RunID, value.Receipt, value.Status, value.Exit
			scopes = value.Scope
		}
		if run != body.RunID {
			continue
		}
		if event.Body.OwnerID != owner {
			return Observed{}, errors.New("verification history owner mismatch")
		}
		if string(mustJSONScope(scopes)) != string(mustJSONScope(before.Scope)) {
			return Observed{}, errors.New("verification event scope differs from its authenticated source")
		}
		if event.Body.Kind == "verification-start" {
			start, _ := DecodeStartEvent(event.Body.Data)
			if command != body.CommandSHA256 || start.Source != body.SourceSnapshotSHA256 {
				return Observed{}, errors.New("verification start command mismatch")
			}
			starts++
			startSequence = event.Body.Sequence
		} else {
			if receipt != receiptHash || status != body.Status || exit != body.ExitCode {
				return Observed{}, errors.New("verification result history mismatch")
			}
			results++
			origin = event
		}
	}
	if starts != 1 || results != 1 || startSequence >= origin.Body.Sequence || latestOnly && origin.Body.Sequence != lastVerification {
		return Observed{}, errors.New("verification is absent, conflicting or superseded in retained Go history")
	}
	if beforeReturn != nil {
		if err := beforeReturn(); err != nil {
			return Observed{}, err
		}
	}
	if err := runlog.ValidateFiles(ctx, store, body.RunID, body.Logs); err != nil {
		return Observed{}, err
	}
	return Observed{Body: body, Source: before, ReceiptSHA256: receiptHash, OriginEventID: origin.Body.EventID, OriginSequence: origin.Body.Sequence}, nil
}

func contentSnapshotAllowsNestedPointerAdvance(before, current source.ContentSnapshot) bool {
	if before.Format != current.Format || before.ProjectSHA256 != current.ProjectSHA256 || !slices.Equal(before.Scope, current.Scope) || len(before.Entries) != len(current.Entries) {
		return false
	}
	changed := false
	for path, expected := range before.Entries {
		actual, ok := current.Entries[path]
		if !ok {
			return false
		}
		if expected == actual {
			continue
		}
		if expected.Kind != "submodule" || actual.Kind != "submodule" || expected.Mode != actual.Mode || expected.SHA256 != actual.SHA256 {
			return false
		}
		changed = true
	}
	return changed
}

func mustJSONScope(scope []string) []byte { raw, _ := json.Marshal(scope); return raw }

// ReadStartSource authenticates the immutable source captured before a start.
// It does not require current source freshness: an unrelated later edit must
// not turn a legitimate disjoint execution into a conflicting pending one.
func ReadStartSource(ctx context.Context, store *safeio.Store, start StartEvent) (source.ContentSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return source.ContentSnapshot{}, err
	}
	if !eventRunID.MatchString(start.RunID) || !eventDigest.MatchString(start.Source) || !canonicalEventScope(start.Scope) {
		return source.ContentSnapshot{}, errors.New("verification start source binding is invalid")
	}
	raw, err := store.ReadFile(project.StateDirectory+"/verification-runs/"+start.RunID+"/source.json", strictjson.MaxBytes)
	digest := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(digest[:]) != start.Source {
		return source.ContentSnapshot{}, errors.New("verification start lacks its exact immutable source")
	}
	captured, err := source.DecodeContent(raw)
	if err != nil || captured.ProjectSHA256 != store.Fingerprint() || string(mustJSONScope(captured.Scope)) != string(mustJSONScope(start.Scope)) {
		return source.ContentSnapshot{}, errors.New("verification start scope contradicts its authenticated source")
	}
	if err := ctx.Err(); err != nil {
		return source.ContentSnapshot{}, err
	}
	return captured, nil
}

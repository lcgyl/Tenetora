package runtimebenchmark

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"math"
	"slices"
	"time"

	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const HistoryPath = stateformat.Directory + "/benchmark-history.json"
const historyLock = stateformat.Directory + "/.benchmark-history.lock"
const historyFormat = "tenetora-go-benchmark-history-v1"

var historyDigest = lazypattern.New(`^[0-9a-f]{64}$`)

type StoredRun struct {
	CreatedAt      time.Time           `json:"created_at"`
	Root           string              `json:"root"`
	Status         string              `json:"status"`
	IncludeRefresh bool                `json:"include_refresh"`
	TotalMS        float64             `json:"total_ms"`
	Steps          []Step              `json:"steps"`
	Sources        Sources             `json:"sources"`
	HookSamples    int                 `json:"hook_samples"`
	HookSummary    []hookmetrics.Group `json:"hook_summary"`
}
type History struct {
	Format          string      `json:"format"`
	RootFingerprint string      `json:"root_fingerprint"`
	Runs            []StoredRun `json:"runs"`
}

func preflightHistory(ctx context.Context, store *safeio.Store) error {
	marker, err := selectHistoryMarker(ctx, store)
	if err != nil {
		return err
	}
	defer marker.Close()
	return preflightHistoryData(ctx, store)
}

func selectHistoryMarker(ctx context.Context, store *safeio.Store) (*safeio.InputVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	marker, version, err := store.SelectInput(ctx, stateformat.Path, strictjson.MaxBytes, safeio.InputAuthored)
	if err != nil {
		return nil, errors.Join(err, errors.New("benchmark history requires existing native project governance; it cannot initialize or repair its marker"))
	}
	if err := stateformat.Validate(marker, store); err != nil {
		version.Close()
		return nil, err
	}
	return version, nil
}

func preflightHistoryData(ctx context.Context, store *safeio.Store) error {
	_, _, version, err := readHistory(ctx, store)
	if version != nil {
		version.Close()
	}
	// A write request may resume a fixed transaction under the history lock.
	// ReadHistory itself still reports the pending input without recovery.
	if benchmarkInputPending(err) {
		return nil
	}
	return err
}
func validStored(run StoredRun) bool {
	if run.CreatedAt.IsZero() || run.Root != "." || !slices.Contains([]string{"pass", "fail"}, run.Status) || run.TotalMS < 0 || math.IsNaN(run.TotalMS) || math.IsInf(run.TotalMS, 0) || run.Steps == nil || len(run.Steps) > 4 || !historyDigest.MatchString(run.Sources.RunningExecutableSHA256) || run.Sources.LauncherSHA256 != "" && !historyDigest.MatchString(run.Sources.LauncherSHA256) || run.Sources.LauncherDiffers != (run.Sources.LauncherSHA256 != "" && run.Sources.LauncherSHA256 != run.Sources.RunningExecutableSHA256) || run.HookSamples < 0 || run.HookSamples > 600 || run.HookSummary == nil || len(run.HookSummary) > 12 || len(run.Steps) == 0 && run.HookSamples == 0 {
		return false
	}
	failed := !run.Sources.Unchanged
	for _, step := range run.Steps {
		if !slices.Contains([]string{"validate", "audit-json", "run-all-native", "refresh-diff", "replay-scaffold-init"}, step.Name) || step.DurationMS < 0 || math.IsNaN(step.DurationMS) || math.IsInf(step.DurationMS, 0) || step.ReturnCode < -1 || step.ReturnCode > math.MaxInt32 || step.StdoutBytes < 0 || step.StderrBytes < 0 {
			return false
		}
		if step.Passed != (step.ReturnCode == 0 && !step.StartupError && !step.TimedOut && !step.Cancelled && step.ProcessTreeClean) {
			return false
		}
		failed = failed || !step.Passed
	}
	count := 0
	for _, group := range run.HookSummary {
		if !slices.Contains([]string{"claude", "codex"}, group.Platform) || !slices.Contains([]string{"session-start", "user-prompt-submit", "stop"}, group.Mode) || group.Origin != "replay" || !slices.Contains([]string{"cold", "warm"}, group.CacheState) || group.Boundary != "launcher-subprocess-wall-time" || group.Samples < 1 || group.Failed < 0 || group.Failed > group.Samples || group.OverSoftBudget < 0 || group.OverSoftBudget > group.Samples || group.P50MS < 0 || group.P95MS < group.P50MS || math.IsNaN(group.P50MS) || math.IsNaN(group.P95MS) || math.IsInf(group.P50MS, 0) || math.IsInf(group.P95MS, 0) || group.SmallSample != (group.Samples < 20) || group.QuantileMethod != "nearest-rank" {
			return false
		}
		count += group.Samples
		failed = failed || group.Failed > 0
	}
	return count == run.HookSamples && (run.Status == "fail") == failed
}
func readHistory(ctx context.Context, store *safeio.Store) (History, []byte, *safeio.InputVersion, error) {
	value := History{historyFormat, store.Fingerprint(), []StoredRun{}}
	raw, version, err := store.SelectInput(ctx, HistoryPath, strictjson.MaxBytes, safeio.InputAuthored)
	if benchmarkInputMissing(err) {
		return value, nil, nil, nil
	}
	if err != nil {
		return value, nil, version, err
	}
	var wire struct {
		Format          string            `json:"format"`
		RootFingerprint string            `json:"root_fingerprint"`
		Runs            []json.RawMessage `json:"runs"`
	}
	if strictjson.DecodeFields(raw, &wire, "format", "root_fingerprint", "runs") != nil || wire.Format != historyFormat || wire.RootFingerprint != store.Fingerprint() || wire.Runs == nil || len(wire.Runs) > 100 {
		return value, raw, version, errors.New("native benchmark history schema/root is invalid; existing data preserved")
	}
	for _, encoded := range wire.Runs {
		var run StoredRun
		if strictjson.DecodeFields(encoded, &run, "created_at", "root", "status", "include_refresh", "total_ms", "steps", "sources", "hook_samples", "hook_summary") != nil || validateRunFields(encoded) != nil {
			return value, raw, version, errors.New("native benchmark run needs exact non-null fields")
		}
		if !validStored(run) {
			return value, raw, version, errors.New("native benchmark run is invalid; existing data preserved")
		}
		value.Runs = append(value.Runs, run)
	}
	return value, raw, version, nil
}

func validateRunFields(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return err
	}
	var steps []json.RawMessage
	if err := strictjson.Decode(fields["steps"], &steps); err != nil {
		return err
	}
	for _, encoded := range steps {
		var step Step
		if err := strictjson.DecodeFields(encoded, &step, "name", "duration_ms", "returncode", "stdout_bytes", "stderr_bytes", "startup_error", "timed_out", "cancelled", "process_tree_clean", "passed"); err != nil {
			return err
		}
	}
	var sources map[string]json.RawMessage
	if err := strictjson.Decode(fields["sources"], &sources); err != nil {
		return err
	}
	required := []string{"running_executable_sha256", "launcher_differs_from_running_executable", "source_unchanged"}
	if _, ok := sources["launcher_sha256"]; ok {
		required = append(required, "launcher_sha256")
	}
	var value Sources
	if err := strictjson.DecodeFields(fields["sources"], &value, required...); err != nil {
		return err
	}
	var groups []json.RawMessage
	if err := strictjson.Decode(fields["hook_summary"], &groups); err != nil {
		return err
	}
	for _, encoded := range groups {
		var group hookmetrics.Group
		if err := strictjson.DecodeFields(encoded, &group, "platform", "mode", "origin", "cache_state", "boundary", "samples", "p50_ms", "p95_ms", "failed", "over_soft_budget", "small_sample", "quantile_method"); err != nil {
			return err
		}
	}
	return nil
}
func ReadHistory(ctx context.Context, store *safeio.Store) (History, error) {
	if store == nil {
		return History{}, errors.New("benchmark history requires explicit store")
	}
	if err := ctx.Err(); err != nil {
		return History{}, err
	}
	value, _, version, err := readHistory(ctx, store)
	if version != nil {
		defer version.Close()
		if err == nil {
			err = version.Check(ctx, store, HistoryPath)
		}
	}
	return value, err
}

func appendHistory(ctx context.Context, store *safeio.Store, result Result) (HistoryMutation, error) {
	return appendHistoryObserved(ctx, store, result, nil)
}

// observe is a bounded same-package test seam, never a CLI/environment option.
// It does not supply input facts, ownership or publication authority.
func appendHistoryObserved(ctx context.Context, store *safeio.Store, result Result, observe func(string)) (HistoryMutation, error) {
	mutation := HistoryMutation{Status: "error"}
	marker, err := selectHistoryMarker(ctx, store)
	if err != nil {
		return mutation, err
	}
	defer marker.Close()
	if err := preflightHistoryData(ctx, store); err != nil {
		return mutation, err
	}
	type parent struct {
		path    string
		version *safeio.MetadataVersion
	}
	parents := []parent{}
	defer func() {
		for _, p := range parents {
			p.version.Close()
		}
	}()
	for _, path := range []string{".", ".tenetora", ".tenetora/state", stateformat.Directory} {
		version, e := store.SelectMetadata(ctx, path, safeio.MetadataObserve)
		if e != nil {
			return mutation, e
		}
		parents = append(parents, parent{path, version})
	}
	safety := func(operation context.Context) error {
		if err := operation.Err(); err != nil {
			return err
		}
		if err := marker.Check(operation, store, stateformat.Path); err != nil {
			return err
		}
		for _, p := range parents {
			if err := p.version.CheckDirectory(operation, store, p.path); err != nil {
				return err
			}
		}
		return nil
	}
	if err := safety(ctx); err != nil {
		return mutation, err
	}
	if _, err := store.EntryKind(historyLock); benchmarkInputMissing(err) {
		var lockProof safeio.PublicationProof
		err = store.PublishModeContext(ctx, historyLock, nil, 0600, func(p safeio.PublicationProof) error { lockProof = p; return safety(ctx) })
		if lockProof.Format != "" {
			err = errors.Join(err, store.CleanupPublication(context.Background(), lockProof))
		}
		if err != nil && (!errors.Is(err, fs.ErrExist) || strongBenchmarkInputError(err) || errors.Is(err, safeio.ErrFixedPending)) {
			return mutation, err
		}
	} else if err != nil {
		return mutation, err
	}
	if err := safety(ctx); err != nil {
		return mutation, err
	}
	if observe != nil {
		observe("before-history-lock")
	}
	release, err := store.LockExisting(ctx, historyLock)
	if err != nil {
		return mutation, err
	}
	defer release()
	if err := safety(ctx); err != nil {
		return mutation, err
	}
	if recovery, recoverErr := store.RecoverFixed(ctx, HistoryPath); recoverErr != nil {
		if recovery.RecoveryRequired {
			mutation.Status = "recovery-required"
		}
		return mutation, recoverErr
	}
	if err := preflightHistory(ctx, store); err != nil {
		return mutation, err
	}
	value, previous, input, err := readHistory(ctx, store)
	if input != nil {
		defer input.Close()
	}
	if err != nil {
		return mutation, err
	}
	mode := fs.FileMode(0600)
	if input != nil {
		facts, err := input.Facts()
		if err != nil {
			return mutation, err
		}
		mode = facts.Mode.Perm()
	}
	run := StoredRun{CreatedAt: result.CreatedAt, Root: ".", Status: result.Status, IncludeRefresh: result.IncludeRefresh, TotalMS: result.TotalMS, Steps: slices.Clone(result.Steps), Sources: result.Sources, HookSummary: []hookmetrics.Group{}}
	if result.Hooks != nil {
		run.HookSamples = len(result.Hooks.Samples)
		run.HookSummary = slices.Clone(result.Hooks.Summary)
	}
	if !validStored(run) {
		return mutation, errors.New("benchmark result cannot be stored as bounded native data")
	}
	value.Runs = append(value.Runs, run)
	if len(value.Runs) > 100 {
		value.Runs = value.Runs[len(value.Runs)-100:]
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(raw)+1 > strictjson.MaxBytes {
		return mutation, errors.New("benchmark history exceeds byte bound")
	}
	raw = append(raw, '\n')
	var proof safeio.PublicationProof
	capture := func(p safeio.PublicationProof) error {
		proof = p
		if err := safety(ctx); err != nil {
			return err
		}
		return preflightHistory(ctx, store)
	}
	if input == nil {
		err = store.PublishModeContext(ctx, HistoryPath, raw, 0600, capture)
	} else {
		sum := sha256.Sum256(previous)
		err = store.ReplaceInput(ctx, HistoryPath, hex.EncodeToString(sum[:]), mode, input, raw, mode, strictjson.MaxBytes, capture)
	}
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	if err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && store.CheckPublication(context.Background(), proof) == nil {
		mutation.OperationCommitted = true
		mutation.Status = "recorded"
	}
	if !mutation.OperationCommitted {
		return mutation, errors.Join(err, errors.New("native benchmark history publication unconfirmed"))
	}
	if observe != nil {
		observe("after-history-publication")
	}
	outputRaw, output, e := store.SelectInput(context.WithoutCancel(ctx), HistoryPath, strictjson.MaxBytes, safeio.InputAuthored)
	if e != nil {
		mutation.Status = "committed-output-changed"
		return mutation, errors.Join(err, e)
	}
	defer output.Close()
	outputFacts, e := output.Facts()
	if e != nil || outputFacts.NativeID != proof.FileID || !bytes.Equal(outputRaw, raw) || store.CheckPublication(context.Background(), proof) != nil {
		mutation.Status = "committed-output-changed"
		return mutation, errors.Join(err, e, safeio.ErrChanged)
	}
	check := func() error {
		if err := safety(context.Background()); err != nil {
			return err
		}
		facts, e := output.Facts()
		if e != nil || facts.Mode.Perm() != mode {
			return safeio.ErrChanged
		}
		visible, e := store.ReadInput(context.WithoutCancel(ctx), HistoryPath, strictjson.MaxBytes, output)
		if e != nil || !bytes.Equal(visible, raw) {
			return errors.Join(e, safeio.ErrChanged)
		}
		return nil
	}
	if e := check(); e != nil {
		mutation.Status = "committed-output-changed"
		return mutation, errors.Join(err, e)
	}
	err = errors.Join(err, store.CleanupPublication(context.Background(), proof))
	if e := check(); e != nil {
		mutation.Status = "committed-output-changed"
		return mutation, errors.Join(err, e)
	}
	if err != nil {
		mutation.Status = "committed-cleanup-unconfirmed"
	}
	return mutation, err
}

package hookmetrics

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
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const maxBytes = 1024 * 1024

var label = lazypattern.New(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
var hashPattern = lazypattern.New(`^[0-9a-f]{64}$`)

type document struct {
	Format          string   `json:"format"`
	RootFingerprint string   `json:"root_fingerprint"`
	Samples         []Sample `json:"samples"`
}

type rawDocument struct {
	Format          string            `json:"format"`
	RootFingerprint string            `json:"root_fingerprint"`
	Samples         []json.RawMessage `json:"samples"`
}

func validate(sample Sample) error {
	if sample.Timestamp.IsZero() || !label.MatchString(sample.Platform) || !slices.Contains([]string{"claude", "codex", "cursor", "opencode", "pi", "zcode", "dsh"}, sample.Platform) || !slices.Contains([]string{"session-start", "user-prompt-submit", "stop", "pre-tool-commit", "pre-tool-external-input", "post-tool-external-input", "subagent-start", "subagent-stop"}, sample.Mode) || !slices.Contains([]string{"native-host", "replay"}, sample.Origin) || !slices.Contains([]string{"cold", "warm", "unknown"}, sample.CacheState) || !slices.Contains([]string{"launcher-subprocess-wall-time", "native-handler-wall-time"}, sample.Boundary) || math.IsNaN(sample.DurationMS) || math.IsInf(sample.DurationMS, 0) || sample.DurationMS < 0 || math.IsNaN(sample.SoftBudgetMS) || math.IsInf(sample.SoftBudgetMS, 0) || sample.SoftBudgetMS <= 0 || sample.ReturnCode < -1 || sample.ReturnCode > math.MaxInt32 {
		return errors.New("native hook metric metadata is invalid")
	}
	unverifiedHandler := !sample.SourceUnchanged && sample.Origin == "native-host" && sample.Boundary == "native-handler-wall-time"
	if len(sample.SourceSHA256) > 3 || len(sample.SourceSHA256) == 0 && !unverifiedHandler {
		return errors.New("native hook metric source binding is invalid")
	}
	for name, value := range sample.SourceSHA256 {
		if !slices.Contains([]string{"binary", "launcher", "handler"}, name) || !hashPattern.MatchString(value) {
			return errors.New("native hook metric source binding is invalid")
		}
	}
	return nil
}

// Summary uses nearest-rank quantiles over current-window typed observations.
// Only current-window observations with a verified unchanged source contribute to the baseline.
func Summary(samples []Sample, days int, now time.Time) (Snapshot, error) {
	result := Snapshot{Format: Format, Status: "not-observed", WindowDays: days, Summary: []Group{}, Limitations: []string{"opt-in native observations or replay; caller-declared origin is not attested host dispatch or execution authority", "nearest-rank descriptive quantiles; fewer than 20 samples is a small group"}}
	if days < 1 || days > 365 || now.IsZero() || len(samples) > MaxSummarySamples {
		return result, errors.New("metric window must be1..365 days with a bounded sample set and clock")
	}
	groups := map[string][]Sample{}
	for _, sample := range samples {
		if err := validate(sample); err != nil {
			return result, err
		}
		if sample.Timestamp.After(now) || sample.Timestamp.Before(now.Add(-time.Duration(days)*24*time.Hour)) {
			continue
		}
		if !sample.SourceUnchanged {
			result.InvalidSamples++
			continue
		}
		key := strings.Join([]string{sample.Platform, sample.Mode, sample.Origin, sample.CacheState, sample.Boundary}, "\x00")
		groups[key] = append(groups[key], sample)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		items := groups[key]
		first := items[0]
		group := Group{Platform: first.Platform, Mode: first.Mode, Origin: first.Origin, CacheState: first.CacheState, Boundary: first.Boundary, Samples: len(items), SmallSample: len(items) < 20, QuantileMethod: "nearest-rank"}
		values := make([]float64, 0, len(items))
		for _, item := range items {
			values = append(values, item.DurationMS)
			if item.ReturnCode != 0 || item.ProcessTreeClean != nil && !*item.ProcessTreeClean {
				group.Failed++
			}
			if item.DurationMS > item.SoftBudgetMS {
				group.OverSoftBudget++
			}
		}
		slices.Sort(values)
		group.P50MS, group.P95MS = values[int(math.Ceil(float64(len(values))*.5))-1], values[int(math.Ceil(float64(len(values))*.95))-1]
		result.Summary = append(result.Summary, group)
		result.Samples += group.Samples
		result.Failed += group.Failed
		result.OverSoftBudget += group.OverSoftBudget
		if group.SmallSample {
			result.SmallSampleGroups++
		}
	}
	if result.Samples > 0 {
		result.Status = "observed"
	} else if result.InvalidSamples > 0 {
		result.Status = "invalid"
	}
	return result, nil
}

func load(ctx context.Context, store *safeio.Store) (document, []byte, *safeio.InputVersion, safeio.InputFacts, error) {
	value := document{Format: Format, RootFingerprint: store.Fingerprint(), Samples: []Sample{}}
	raw, version, err := store.SelectInput(ctx, Path, maxBytes, safeio.InputAuthored)
	if metricInputAbsent(err) {
		return value, nil, nil, safeio.InputFacts{}, nil
	}
	if err != nil {
		return value, nil, version, safeio.InputFacts{}, err
	}
	info, err := version.Facts()
	if err != nil {
		return value, nil, version, info, err
	}
	if err := version.Check(ctx, store, Path); err != nil {
		return value, nil, version, info, err
	}
	var wire rawDocument
	if strictjson.DecodeFields(raw, &wire, "format", "root_fingerprint", "samples") != nil || wire.Format != Format || wire.RootFingerprint != store.Fingerprint() || wire.Samples == nil || len(wire.Samples) > MaxSamples {
		return value, raw, version, info, errors.New("native metric cache is invalid or belongs to a different project")
	}
	for _, rawSample := range wire.Samples {
		var sample Sample
		fields := map[string]json.RawMessage{}
		if strictjson.Decode(rawSample, &fields) != nil {
			return value, raw, version, info, errors.New("native metric sample is invalid")
		}
		required := []string{"timestamp", "platform", "mode", "origin", "cache_state", "boundary", "duration_ms", "returncode", "soft_budget_ms", "source_sha256", "source_unchanged"}
		if _, ok := fields["process_tree_clean"]; ok {
			required = append(required, "process_tree_clean")
		}
		if strictjson.DecodeFields(rawSample, &sample, required...) != nil {
			return value, raw, version, info, errors.New("native metric sample needs exact non-null fields")
		}
		if err := validate(sample); err != nil {
			return value, raw, version, info, err
		}
		value.Samples = append(value.Samples, sample)
	}
	return value, raw, version, info, nil
}

// Typed selection may report both a missing public name and loss of the
// original selection. Only genuine, unselected absence is an empty cache.
func metricInputAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) && !errors.Is(err, safeio.ErrFixedPending) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

func Read(ctx context.Context, store *safeio.Store, days int, now time.Time) (Snapshot, error) {
	empty, err := Summary(nil, days, now)
	if err != nil || store == nil {
		return empty, errors.Join(err, errors.New("metrics require an explicit project store"))
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	value, _, file, _, err := load(ctx, store)
	if file != nil {
		defer file.Close()
	}
	if err != nil {
		empty.Status, empty.InvalidSamples = "invalid", 1
		return empty, err
	}
	return Summary(value.Samples, days, now)
}

func Record(ctx context.Context, store *safeio.Store, sample Sample) (Mutation, error) {
	result := Mutation{Status: "error"}
	if err := validate(sample); err != nil {
		return result, err
	}
	if store == nil {
		return result, errors.New("metrics require an explicit project store")
	}
	root, err := store.RootInfo()
	if err != nil {
		return result, err
	}
	canonical, err := store.OpenDirectory(".tenetora")
	if err != nil {
		return result, errors.New("hook metrics do not initialize project governance")
	}
	defer canonical.Close()
	selected, err := canonical.Stat(".")
	if err != nil {
		return result, err
	}
	type pinnedDirectory struct {
		path   string
		handle *os.Root
		info   fs.FileInfo
	}
	parents := []pinnedDirectory{}
	defer func() {
		for _, parent := range parents {
			parent.handle.Close()
		}
	}()
	check := func(operation context.Context) error {
		if err := operation.Err(); err != nil {
			return err
		}
		live, err := governance.OpenProjectRoot(store.Path())
		if err != nil {
			return safeio.ErrChanged
		}
		defer live.Close()
		actual, err := live.RootInfo()
		if err != nil || !os.SameFile(root, actual) || root.Mode() != actual.Mode() {
			return safeio.ErrChanged
		}
		directory, err := store.OpenDirectory(".tenetora")
		if err != nil {
			return safeio.ErrChanged
		}
		defer directory.Close()
		actual, err = directory.Stat(".")
		if err != nil || !os.SameFile(selected, actual) || selected.Mode() != actual.Mode() {
			return safeio.ErrChanged
		}
		for _, parent := range parents {
			live, err := store.OpenDirectory(parent.path)
			if err != nil {
				return safeio.ErrChanged
			}
			actual, err := live.Stat(".")
			live.Close()
			if err != nil || !os.SameFile(parent.info, actual) || parent.info.Mode() != actual.Mode() {
				return safeio.ErrChanged
			}
		}
		return nil
	}
	if err := check(ctx); err != nil {
		return result, err
	}
	_, _, initial, _, err := load(ctx, store)
	if initial != nil {
		initial.Close()
	}
	if err != nil && !errors.Is(err, safeio.ErrFixedPending) {
		return result, err
	}
	release, err := store.Lock(ctx, Directory+"/.metrics.lock")
	if err != nil {
		return result, err
	}
	defer release()
	if err := check(ctx); err != nil {
		return result, err
	}
	for _, path := range []string{".tenetora/.cache", ".tenetora/.cache/hook-timing", Directory} {
		handle, e := store.OpenDirectory(path)
		if e != nil {
			return result, e
		}
		info, e := handle.Stat(".")
		if e != nil {
			handle.Close()
			return result, e
		}
		parents = append(parents, pinnedDirectory{path, handle, info})
	}
	if recovery, recoverErr := store.RecoverFixed(ctx, Path); recoverErr != nil {
		if recovery.RecoveryRequired {
			result.Status = "recovery-required"
		}
		return result, recoverErr
	}
	value, previous, file, info, err := load(ctx, store)
	if file != nil {
		defer file.Close()
	}
	if err != nil {
		return result, err
	}
	// Clone only the explicit typed source map, never arbitrary producer payload.
	sample.SourceSHA256 = cloneSources(sample.SourceSHA256)
	value.Samples = append(value.Samples, sample)
	if len(value.Samples) > MaxSamples {
		value.Samples = value.Samples[len(value.Samples)-MaxSamples:]
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil || len(raw)+1 > maxBytes {
		return result, errors.New("native metric cache exceeds its bounded size")
	}
	raw = append(raw, '\n')
	var proof safeio.PublicationProof
	capture := func(p safeio.PublicationProof) error { proof = p; return check(ctx) }
	if file == nil {
		err = store.PublishModeContext(ctx, Path, raw, 0600, capture)
	} else {
		sum := sha256.Sum256(previous)
		err = store.ReplaceInput(ctx, Path, hex.EncodeToString(sum[:]), info.Mode.Perm(), file, raw, info.Mode.Perm(), maxBytes, capture)
	}
	fixed, fixedError := safeio.FixedOutcomeFromError(err)
	if err == nil || fixedError && fixed.Committed || !fixedError && proof.Format != "" && store.CheckPublication(context.Background(), proof) == nil {
		result.OperationCommitted, result.Status = true, "recorded"
	}
	if !result.OperationCommitted {
		return result, errors.Join(err, errors.New("native metric publication is unconfirmed"))
	}
	if e := store.CheckPublication(context.Background(), proof); e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	visible, output, e := store.SelectPublicationInput(context.Background(), proof, Path, maxBytes)
	if e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	defer output.Close()
	outputInfo, e := output.Facts()
	if e != nil || !bytes.Equal(visible, raw) || store.CheckPublication(context.Background(), proof) != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e, safeio.ErrChanged)
	}
	expectedMode := fs.FileMode(0600)
	if file != nil {
		expectedMode = info.Mode.Perm()
	}
	checkOutput := func() error {
		if e := check(context.Background()); e != nil {
			return e
		}
		if e := output.Check(context.Background(), store, Path); e != nil || proof.Mode != uint32(expectedMode) || outputInfo.NativeID != proof.FileID {
			return safeio.ErrChanged
		}
		visible, e := store.ReadInput(context.Background(), Path, maxBytes, output)
		if e != nil || !bytes.Equal(visible, raw) {
			return errors.Join(e, safeio.ErrChanged)
		}
		return nil
	}
	if e := checkOutput(); e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e, safeio.ErrChanged)
	}
	err = errors.Join(err, store.CleanupPublication(context.Background(), proof))
	if e := checkOutput(); e != nil {
		result.Status = "committed-output-changed"
		return result, errors.Join(err, e)
	}
	if err != nil {
		result.Status = "committed-cleanup-unconfirmed"
	}
	return result, err
}

func cloneSources(input map[string]string) map[string]string {
	output := make(map[string]string, len(input))
	for key, value := range input {
		output[key] = value
	}
	return output
}

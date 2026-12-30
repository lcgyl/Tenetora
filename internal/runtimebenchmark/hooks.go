package runtimebenchmark

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
)

func snapshotContext(ctx context.Context, sourceStore *safeio.Store, target string) error {
	return snapshotContextSelected(ctx, sourceStore, target, nil)
}

func snapshotContextSelected(ctx context.Context, sourceStore *safeio.Store, target string, afterCopy func(string) error) error {
	protection, err := localenv.ReadSnapshot(sourceStore)
	if err != nil {
		return err
	}
	pending := []string{".tenetora/README.md", ".tenetora/INDEX.md", ".tenetora/rules", ".tenetora/workflows", ".tenetora/agents", ".tenetora/wiki", ".tenetora/manifest.json", ".tenetora/profile.json"}
	entries, total := 0, 0
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		entries++
		if entries > 10000 {
			return errors.New("replay context exceeds10000 entries")
		}
		for _, protected := range protection.Paths {
			if path == protected || strings.HasPrefix(path, protected+"/") || strings.HasPrefix(protected, path+"/") {
				return errors.New("replay context overlaps protected local data")
			}
		}
		kind, err := sourceStore.EntryKind(path)
		if benchmarkInputMissing(err) {
			continue
		}
		if err != nil {
			return err
		}
		if kind.IsDir() {
			if strings.Count(path, "/") > 64 {
				return errors.New("replay context exceeds depth bound")
			}
			directory, err := sourceStore.SelectMetadata(ctx, path, safeio.MetadataObserve)
			if err != nil {
				return err
			}
			values, err := sourceStore.ReadDirBounded(ctx, path, 10000)
			if err == nil {
				err = directory.CheckDirectory(ctx, sourceStore, path)
			}
			directory.Close()
			if err != nil {
				return err
			}
			for _, entry := range values {
				pending = append(pending, path+"/"+entry.Name())
			}
			continue
		}
		if !kind.IsRegular() {
			return errors.New("replay context is redirected or special")
		}
		raw, input, err := sourceStore.SelectInput(ctx, path, 2*1024*1024, safeio.InputAuthored)
		if err != nil {
			return err
		}
		total += len(raw)
		if total > 64*1024*1024 {
			input.Close()
			return errors.New("replay context exceeds64MiB")
		}
		destination := filepath.Join(target, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			input.Close()
			return err
		}
		if err := os.WriteFile(destination, raw, 0600); err != nil {
			input.Close()
			return err
		}
		if afterCopy != nil {
			if err := afterCopy(path); err != nil {
				input.Close()
				return err
			}
		}
		last, err := sourceStore.ReadInput(ctx, path, 2*1024*1024, input)
		input.Close()
		if err != nil || !bytes.Equal(raw, last) {
			return errors.Join(err, errors.New("source governance context changed during replay copy"))
		}
	}
	return localenv.ValidateSnapshot(sourceStore, protection)
}

func runHooks(ctx context.Context, store *safeio.Store, options Options, launcher *executable, result *Result) error {
	_, input, err := store.SelectInput(ctx, ".tenetora/README.md", 2*1024*1024, safeio.InputAuthored)
	if err != nil {
		return errors.Join(err, errors.New("hook benchmark requires existing unredirected governance README"))
	}
	input.Close()
	result.Hooks = &HookResult{Origin: "replay", Boundary: "launcher-subprocess-wall-time", CacheDefinition: "cold: first event in a fresh actual native scaffold; warm: consecutive event in the same snapshot; both use fresh processes and uncontrolled OS disk caches", Samples: []hookmetrics.Sample{}, Summary: []hookmetrics.Group{}, Limitations: []string{"replay-scaffold boundary: native init creates new marker/root identity; only bounded governance context is copied as ordinary data", "real owned launcher/handler replay does not prove native host dispatch, host queue latency or model latency", "quantiles include failed child outcomes; unsupported handlers remain failures", "installed launcher may differ from the running source; exact binary hashes are exposed"}}
	result.Status = "pass"
	for _, event := range []struct{ mode, name string }{{"session-start", "SessionStart"}, {"user-prompt-submit", "UserPromptSubmit"}, {"stop", "Stop"}} {
		for index := 0; index < options.Samples; index++ {
			if _, _, err := nativeinstall.Inspect(options.NativeHome); err != nil {
				return err
			}
			if err := launcher.check(ctx); err != nil {
				result.Sources.Unchanged = false
				return err
			}
			root, err := os.MkdirTemp("", "tenetora-native-hook-replay-")
			if err != nil {
				return err
			}
			err = func() error {
				defer os.RemoveAll(root)
				environment := append(source.RepositoryEnv(), "TENETORA_HOME="+filepath.Join(root, "machine-home"), "TENETORA_REGISTRY_HOME="+filepath.Join(root, "inventory-home"), "TENETORA_HOOK_TIMING=off")
				prepare, err := runStep(ctx, root, "replay-scaffold-init", launcher, []string{"init", "--path", root, "--write", "--mode", "scaffold", "--tools", "generic", "--gitignore", "no", "--migrate", "ignore", "--entrypoints", "plan", "--repository-scope", "parent", "--json"}, nil, environment)
				if err != nil {
					return err
				}
				if !prepare.Passed {
					result.Steps = append(result.Steps, prepare)
					result.Status = "fail"
					return ErrMeasuredFailure
				}
				result.Hooks.ScaffoldPreparations++
				if err := snapshotContext(ctx, store, root); err != nil {
					return err
				}
				payload := map[string]any{"cwd": root, "session_id": "latency-observation", "hook_event_name": event.name}
				if event.mode == "user-prompt-submit" {
					payload["prompt"] = "Explain the existing project"
				}
				if event.mode == "stop" {
					payload["stop_hook_active"] = false
				}
				raw, _ := json.Marshal(payload)
				for _, phase := range []string{"cold", "warm"} {
					step, err := runStep(ctx, root, event.mode, launcher, []string{"hook", event.mode, "--platform", options.HookPlatform, "--path", root}, bytes.NewReader(raw), environment)
					if err != nil {
						result.Sources.Unchanged = false
						return err
					}
					sample := hookmetrics.Sample{Timestamp: time.Now().UTC(), Platform: options.HookPlatform, Mode: event.mode, Origin: "replay", CacheState: phase, Boundary: "launcher-subprocess-wall-time", DurationMS: step.DurationMS, ReturnCode: step.ReturnCode, SoftBudgetMS: options.SoftBudgetMS, SourceSHA256: map[string]string{"binary": launcher.sha}, SourceUnchanged: true}
					clean := step.ProcessTreeClean
					sample.ProcessTreeClean = &clean
					result.Hooks.Samples = append(result.Hooks.Samples, sample)
					if !step.Passed {
						result.Status = "fail"
					}
				}
				return nil
			}()
			if err != nil {
				return err
			}
			if _, _, err := nativeinstall.Inspect(options.NativeHome); err != nil {
				return err
			}
		}
	}
	summary, err := hookmetrics.Summary(result.Hooks.Samples, 1, time.Now().UTC())
	if err != nil {
		return err
	}
	result.Hooks.Summary = summary.Summary
	return nil
}

func binarySHA(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

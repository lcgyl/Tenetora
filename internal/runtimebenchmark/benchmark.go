// Package runtimebenchmark measures actual native CLI subprocesses. Results are
// bounded observations and optional ordinary history, never verification proof.
package runtimebenchmark

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"path/filepath"
	"runtime"
	"time"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/verification"
)

type Options struct {
	Executable, NativeHome, HookPlatform    string
	IncludeRefresh, KeepGoing, Write, Hooks bool
	Samples                                 int
	SoftBudgetMS                            float64
}

var ErrMeasuredFailure = errors.New("native benchmark child failed")

type Step struct {
	Name             string  `json:"name"`
	DurationMS       float64 `json:"duration_ms"`
	ReturnCode       int     `json:"returncode"`
	StdoutBytes      int64   `json:"stdout_bytes"`
	StderrBytes      int64   `json:"stderr_bytes"`
	StartupError     bool    `json:"startup_error"`
	TimedOut         bool    `json:"timed_out"`
	Cancelled        bool    `json:"cancelled"`
	ProcessTreeClean bool    `json:"process_tree_clean"`
	Passed           bool    `json:"passed"`
}
type Sources struct {
	RunningExecutableSHA256 string `json:"running_executable_sha256"`
	LauncherSHA256          string `json:"launcher_sha256,omitempty"`
	LauncherDiffers         bool   `json:"launcher_differs_from_running_executable"`
	Unchanged               bool   `json:"source_unchanged"`
}
type HookResult struct {
	Origin               string               `json:"origin"`
	Boundary             string               `json:"boundary"`
	CacheDefinition      string               `json:"cache_definition"`
	Samples              []hookmetrics.Sample `json:"samples"`
	Summary              []hookmetrics.Group  `json:"summary"`
	ScaffoldPreparations int                  `json:"scaffold_preparations"`
	Limitations          []string             `json:"limitations"`
}
type HistoryMutation struct {
	Status             string `json:"status"`
	OperationCommitted bool   `json:"operation_committed"`
}
type Result struct {
	Format                string           `json:"format"`
	Root                  string           `json:"root"`
	CreatedAt             time.Time        `json:"created_at"`
	Status                string           `json:"status"`
	IncludeRefresh        bool             `json:"include_refresh"`
	TotalMS               float64          `json:"total_ms"`
	Steps                 []Step           `json:"steps"`
	Hooks                 *HookResult      `json:"hooks,omitempty"`
	Sources               Sources          `json:"sources"`
	History               *HistoryMutation `json:"history,omitempty"`
	AuthorizationEligible bool             `json:"authorization_eligible"`
}

type executable struct {
	store           *safeio.Store
	input           *safeio.InputVersion
	parent          *safeio.MetadataVersion
	path, name, sha string
}

func pinExecutable(ctx context.Context, path string) (*executable, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	parent, err := governance.OpenProjectRoot(filepath.Dir(canonical))
	if err != nil {
		return nil, err
	}
	metadata, err := parent.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		parent.Close()
		return nil, err
	}
	raw, input, err := parent.SelectInput(ctx, filepath.Base(canonical), 64*1024*1024, safeio.InputAuthored)
	if err != nil {
		metadata.Close()
		parent.Close()
		return nil, err
	}
	value := &executable{store: parent, input: input, parent: metadata, path: canonical, name: filepath.Base(canonical)}
	if err := metadata.CheckDirectory(ctx, parent, "."); err != nil {
		value.close()
		return nil, err
	}
	sum := sha256.Sum256(raw)
	value.sha = hex.EncodeToString(sum[:])
	return value, nil
}
func (e *executable) close() {
	e.input.Close()
	e.parent.Close()
	e.store.Close()
}
func (e *executable) check(ctx context.Context) error {
	if err := e.parent.CheckDirectory(ctx, e.store, "."); err != nil {
		return err
	}
	raw, err := e.store.ReadInput(ctx, e.name, 64*1024*1024, e.input)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != e.sha {
		return errors.New("native benchmark executable changed")
	}
	return nil
}

type counter struct{ bytes int64 }

func (c *counter) Write(raw []byte) (int, error) { c.bytes += int64(len(raw)); return len(raw), nil }

func runStep(ctx context.Context, root, name string, executable *executable, args []string, input io.Reader, environment []string) (Step, error) {
	step := Step{Name: name, ReturnCode: -1}
	if err := executable.check(ctx); err != nil {
		return step, err
	}
	var output, errout counter
	start := time.Now()
	process, runErr := verification.RunProcess(ctx, root, append([]string{executable.path}, args...), 2*time.Minute, environment, input, &output, &errout)
	step.DurationMS = float64(time.Since(start).Nanoseconds()) / 1e6
	step.StdoutBytes, step.StderrBytes = output.bytes, errout.bytes
	if runErr != nil {
		return step, runErr
	}
	step.ReturnCode, step.StartupError, step.TimedOut, step.Cancelled, step.ProcessTreeClean, step.Passed = process.ExitCode, process.StartupError, process.TimedOut, process.Cancelled, process.ProcessTreeClean, process.Passed
	if err := executable.check(context.WithoutCancel(ctx)); err != nil {
		return step, err
	}
	return step, nil
}

// Run executes real validate/audit/run-all processes or owned launcher replay.
// It never substitutes a callback/no-op/SDK call for a CLI subprocess.
func Run(ctx context.Context, root string, options Options) (Result, error) {
	result := Result{Format: "tenetora-go-benchmark-v1", Root: ".", CreatedAt: time.Now().UTC(), Status: "fail", IncludeRefresh: options.IncludeRefresh && !options.Hooks, Steps: []Step{}}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return result, errors.New("native benchmark process-tree cleanup is not implemented on this platform")
	}
	if options.Samples < 1 || options.Samples > 100 || math.IsNaN(options.SoftBudgetMS) || math.IsInf(options.SoftBudgetMS, 0) || options.SoftBudgetMS <= 0 {
		return result, errors.New("samples must be1..100 and soft budget positive/finite")
	}
	if options.HookPlatform != "claude" && options.HookPlatform != "codex" {
		return result, errors.New("hook platform must be claude or codex")
	}
	store, err := governance.OpenProjectRoot(root)
	if err != nil {
		return result, err
	}
	defer store.Close()
	selectedRoot, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return result, err
	}
	defer selectedRoot.Close()
	checkRoot := func() error {
		return selectedRoot.CheckDirectory(ctx, store, ".")
	}
	if options.Write {
		if err := preflightHistory(ctx, store); err != nil {
			return result, err
		}
	}
	running, err := pinExecutable(ctx, options.Executable)
	if err != nil {
		return result, err
	}
	defer running.close()
	result.Sources = Sources{RunningExecutableSHA256: running.sha, Unchanged: true}
	started := time.Now()
	if options.Hooks {
		if options.HookPlatform != "claude" && options.HookPlatform != "codex" {
			return result, errors.New("hook platform must be claude or codex")
		}
		bundle, receipt, inspectErr := nativeinstall.Inspect(options.NativeHome)
		if inspectErr != nil {
			return result, errors.New("hook benchmark requires an exact inspected owned native launcher")
		}
		launcher, err := pinExecutable(ctx, filepath.Join(options.NativeHome, "bin", "tenetora"))
		if err != nil {
			return result, err
		}
		defer launcher.close()
		expected, err := filepath.EvalSymlinks(filepath.Join(options.NativeHome, "releases", receipt.ReleaseID, "bin", "tenetora"))
		if err != nil || expected != launcher.path || launcher.sha != binarySHA(bundle.Binary) {
			return result, errors.New("owned launcher changed between inspection and selection")
		}
		result.Sources.LauncherSHA256, result.Sources.LauncherDiffers = launcher.sha, launcher.sha != running.sha
		err = runHooks(ctx, store, options, launcher, &result)
		if err != nil {
			result.Status = "fail"
			result.TotalMS = float64(time.Since(started).Nanoseconds()) / 1e6
			return result, err
		}
	} else {
		steps := []struct {
			name string
			args []string
		}{{"validate", []string{"validate", "--path", store.Path(), "--json"}}, {"audit-json", []string{"audit", "--path", store.Path(), "--format", "json"}}, {"run-all-native", []string{"run-all", "--path", store.Path(), "--runner", "go", "--json"}}}
		if options.IncludeRefresh {
			steps = append(steps, struct {
				name string
				args []string
			}{"refresh-diff", []string{"refresh", "--path", store.Path(), "--strategy", "diff", "--migrate", "plan", "--entrypoints", "plan", "--repository-scope", "parent", "--skip-global-migration-scan"}})
		}
		result.Status = "pass"
		for _, item := range steps {
			if err := checkRoot(); err != nil {
				result.Status = "fail"
				result.TotalMS = float64(time.Since(started).Nanoseconds()) / 1e6
				return result, err
			}
			step, err := runStep(ctx, store.Path(), item.name, running, item.args, nil, source.RepositoryEnv())
			result.Steps = append(result.Steps, step)
			if err != nil {
				result.Sources.Unchanged = false
				result.Status = "fail"
				result.TotalMS = float64(time.Since(started).Nanoseconds()) / 1e6
				return result, err
			}
			if err := checkRoot(); err != nil {
				result.Status = "fail"
				return result, err
			}
			if !step.Passed {
				result.Status = "fail"
				if !options.KeepGoing {
					break
				}
			}
		}
	}
	result.TotalMS = float64(time.Since(started).Nanoseconds()) / 1e6
	if err := checkRoot(); err != nil {
		result.Status = "fail"
		return result, err
	}
	if err := running.check(ctx); err != nil {
		result.Sources.Unchanged = false
		result.Status = "fail"
		return result, err
	}
	if options.Write {
		mutation, err := appendHistory(ctx, store, result)
		result.History = &mutation
		if err != nil {
			return result, err
		}
	}
	return result, ctx.Err()
}

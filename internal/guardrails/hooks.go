package guardrails

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/verification"
)

const customDirectory = ".tenetora/guardrails/custom"
const MaxHooks = 64
const MaxHookOutput = 64 * 1024

type Options struct {
	Only        []string
	HookTimeout time.Duration
}
type HookResult struct {
	Path             string `json:"path"`
	Status           string `json:"status"`
	ExitCode         int    `json:"exit_code"`
	TimedOut         bool   `json:"timed_out"`
	ProcessTreeClean bool   `json:"process_tree_clean"`
	Output           string `json:"output"`
	OutputTruncated  bool   `json:"output_truncated"`
}

type outputBuffer struct {
	sync.Mutex
	bytes.Buffer
	truncated bool
}

func (b *outputBuffer) Write(raw []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	n := len(raw)
	remaining := MaxHookOutput - b.Len()
	if len(raw) > remaining {
		b.truncated = true
		raw = raw[:remaining]
	}
	b.Buffer.Write(raw)
	return n, nil
}

func hookCommand(path string, mode fs.FileMode) ([]string, bool, error) {
	suffix := strings.ToLower(filepath.Ext(path))
	switch suffix {
	case ".md", ".txt", ".json", ".yaml", ".yml":
		return nil, false, nil
	case ".py":
		for _, name := range []string{"python3", "python"} {
			if tool, err := exec.LookPath(name); err == nil {
				return []string{tool, path}, true, nil
			}
		}
		return nil, true, errors.New("custom Python hook requires an available project interpreter")
	case ".sh":
		tool, err := exec.LookPath("bash")
		if err != nil {
			return nil, true, errors.New("custom shell hook requires bash")
		}
		return []string{tool, path}, true, nil
	default:
		if mode.Perm()&0o111 != 0 {
			return []string{path}, true, nil
		}
		return nil, false, nil
	}
}

func runHooks(ctx context.Context, store *safeio.Store, root string, result *Result, timeout time.Duration) error {
	entries, err := store.ReadDir(customDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > MaxHooks {
		return errors.New("custom hook count exceeds bound")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := customDirectory + "/" + entry.Name()
		mode, err := store.EntryKind(path)
		if err != nil {
			return err
		}
		if mode.IsDir() {
			continue
		}
		command, selected, err := hookCommand(filepath.Join(root, filepath.FromSlash(path)), mode)
		if !selected {
			continue
		}
		if err != nil {
			result.Hooks = append(result.Hooks, HookResult{Path: publicPath(path), Status: "blocked", ExitCode: 2, Output: "custom-interpreter-unavailable"})
			return err
		}
		before, err := store.ReadFile(path, MaxFileBytes)
		if err != nil {
			return err
		}
		beforeSHA := sha256.Sum256(before)
		env := []string{}
		for _, value := range os.Environ() {
			if !strings.HasPrefix(value, "TENETORA_ROOT=") {
				env = append(env, value)
			}
		}
		env = append(env, "TENETORA_ROOT="+root)
		var output outputBuffer
		executed, err := verification.RunProcess(ctx, root, command, timeout, env, nil, &output, &output)
		if err != nil {
			return err
		}
		hook := HookResult{Path: publicPath(path), Status: "passed", ExitCode: executed.ExitCode, TimedOut: executed.TimedOut, ProcessTreeClean: executed.ProcessTreeClean, Output: inputguard.RedactOutput(output.String()), OutputTruncated: output.truncated || utf8.RuneCountInString(output.String()) > 160}
		if !executed.Passed {
			hook.Status = "failed"
		}
		after, readErr := store.ReadFile(path, MaxFileBytes)
		if readErr != nil || sha256.Sum256(after) != beforeSHA {
			hook.Status = "failed"
		}
		result.Hooks = append(result.Hooks, hook)
		if hook.Status != "passed" {
			result.Status = "fail"
			result.ExitCode = hook.ExitCode
			if result.ExitCode <= 0 {
				result.ExitCode = 1
			}
			return nil
		}
	}
	return nil
}

func Run(ctx context.Context, root string, options Options) (Result, error) {
	if options.HookTimeout == 0 {
		options.HookTimeout = 60 * time.Second
	}
	if options.HookTimeout <= 0 || options.HookTimeout > 24*time.Hour {
		return Result{}, errors.New("custom hook timeout is outside supported range")
	}
	canonical, err := filepath.Abs(root)
	if err != nil {
		return Result{}, err
	}
	canonical, err = filepath.EvalSymlinks(canonical)
	if err != nil {
		return Result{}, err
	}
	store, err := safeio.Open(canonical)
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	result, err := scan(ctx, store, options.Only)
	if err != nil {
		return result, err
	}
	if result.Status != "pass" {
		return result, nil
	}
	if err := runHooks(ctx, store, canonical, &result, options.HookTimeout); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return result, nil
}

// Scan runs only the named native static checks. Unlike Run it never invokes
// project custom hooks; the commit guard historically scans secret/path only.
func Scan(ctx context.Context, root string, only []string) (Result, error) {
	store, err := safeio.Open(root)
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	return scan(ctx, store, only)
}

var _ io.Writer = (*outputBuffer)(nil)

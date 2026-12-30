// Package acceptancetrace records opt-in native acceptance observations on
// stderr. Observations never participate in ownership, cleanup, or success.
package acceptancetrace

import (
	"encoding/json"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

var emitterMu sync.Mutex
var processEmitter *emitter

func Enabled() bool { return os.Getenv("TENETORA_ACCEPTANCE_TRACE") == "1" }

// PayloadEnabled requires a separately marked, isolated profile. The process
// fact trace can run without it, but SDK/configuration bytes cannot.
func PayloadEnabled() bool {
	if !Enabled() {
		return false
	}
	root := os.Getenv("TENETORA_ACCEPTANCE_PROFILE")
	if root == "" || !filepath.IsAbs(root) {
		return false
	}
	root = filepath.Clean(root)
	same := func(a, b string) bool {
		if runtime.GOOS == "windows" {
			return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
		}
		return filepath.Clean(a) == filepath.Clean(b)
	}
	current, err := user.Current()
	if err != nil || current.HomeDir == "" || same(root, current.HomeDir) {
		return false
	}
	if relative, err := filepath.Rel(root, current.HomeDir); err == nil && filepath.IsLocal(relative) {
		return false // An ancestor of the real account is not an isolated profile.
	}
	if !same(root, os.Getenv("USERPROFILE")) || !same(root, os.Getenv("HOME")) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || !same(root, resolved) {
		return false
	}
	for _, key := range []string{"CODEX_HOME", "CLAUDE_CONFIG_DIR"} {
		value := os.Getenv(key)
		if value == "" {
			return false
		}
		resolved, err := filepath.EvalSymlinks(value)
		if err != nil {
			return false
		}
		relative, err := filepath.Rel(root, resolved)
		if err != nil || relative == "." || !filepath.IsLocal(relative) {
			return false
		}
	}
	for _, key := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_OPENAI_API_KEY", "CODEX_API_KEY"} {
		if os.Getenv(key) != "" {
			return false
		}
	}
	marker := filepath.Join(root, ".tenetora-acceptance-profile.json")
	info, err := os.Lstat(marker)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return false
	}
	raw, err := os.ReadFile(marker)
	var value struct {
		Format  string `json:"format"`
		Profile string `json:"profile"`
	}
	return err == nil && json.Unmarshal(raw, &value) == nil &&
		value.Format == "tenetora-native-acceptance-profile-v1" && same(value.Profile, root)
}

func Record(kind string, data any) {
	if !Enabled() {
		return
	}
	value := struct {
		Format string `json:"format"`
		Kind   string `json:"kind"`
		PID    int    `json:"observer_pid"`
		At     string `json:"at"`
		Data   any    `json:"data"`
	}{"tenetora-native-acceptance-observation-v1", kind, os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano), data}
	raw, err := json.Marshal(value)
	invalid := err != nil || len(raw) > 2*1024*1024
	if invalid {
		raw, _ = json.Marshal(map[string]any{"format": value.Format, "kind": "observation-incomplete", "source_kind": kind, "observer_pid": value.PID, "at": value.At})
	}
	activeEmitter().enqueue(append(raw, '\n'), invalid || kind == "observation-incomplete")
}

type Summary struct {
	Written    uint64 `json:"written"`
	Dropped    uint64 `json:"dropped"`
	Errors     uint64 `json:"write_errors"`
	Incomplete uint64 `json:"incomplete"`
	Drained    bool   `json:"drained"`
	Complete   bool   `json:"complete"`
}

type traceItem struct {
	raw   []byte
	fence bool
}

type emitter struct {
	mu       sync.Mutex
	queue    chan traceItem
	sink     io.Writer
	done     chan struct{}
	capacity int
	ending   bool
	summary  Summary
}

func newEmitter(sink io.Writer, capacity int) *emitter {
	// One additional slot is reserved for the terminal fence. Producers never
	// wait for a pipe or for a free observation slot.
	e := &emitter{queue: make(chan traceItem, capacity+1), sink: sink, done: make(chan struct{}), capacity: capacity}
	go e.writeLoop()
	return e
}

func activeEmitter() *emitter {
	emitterMu.Lock()
	defer emitterMu.Unlock()
	if processEmitter == nil {
		processEmitter = newEmitter(os.Stderr, 64)
	}
	return processEmitter
}

func (e *emitter) enqueue(raw []byte, incomplete bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if incomplete {
		e.summary.Incomplete++
	}
	if e.ending || len(e.queue) >= e.capacity {
		e.summary.Dropped++
		return
	}
	e.queue <- traceItem{raw: raw}
}

func (e *emitter) state() Summary {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.summary
	s.Complete = s.Drained && s.Dropped == 0 && s.Errors == 0 && s.Incomplete == 0
	return s
}

func (e *emitter) writeLoop() {
	for item := range e.queue {
		if item.fence {
			s := e.state()
			s.Drained = true
			s.Complete = s.Dropped == 0 && s.Errors == 0 && s.Incomplete == 0
			raw, _ := json.Marshal(map[string]any{"format": "tenetora-native-acceptance-observation-v1", "kind": "trace-session-end",
				"observer_pid": os.Getpid(), "at": time.Now().UTC().Format(time.RFC3339Nano), "data": s})
			raw = append(raw, '\n')
			n, err := e.sink.Write(raw)
			e.mu.Lock()
			if err != nil || n != len(raw) {
				e.summary.Errors++
			}
			e.summary.Drained = true
			e.mu.Unlock()
			close(e.done)
			return
		}
		n, err := e.sink.Write(item.raw)
		e.mu.Lock()
		if err != nil || n != len(item.raw) {
			e.summary.Errors++
		} else {
			e.summary.Written++
		}
		e.mu.Unlock()
	}
}

func (e *emitter) finish(timeout time.Duration) Summary {
	e.mu.Lock()
	if !e.ending {
		e.ending = true
		e.queue <- traceItem{fence: true} // the reserved slot is always available
	}
	e.mu.Unlock()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-e.done:
	case <-timer.C:
	}
	return e.state()
}

// Finish is called only after the CLI business operation has returned. A
// missing/incomplete terminal fence invalidates observation completeness;
// diagnostics never extend an SDK or cleanup deadline.
func Finish(timeout time.Duration) Summary {
	emitterMu.Lock()
	e := processEmitter
	emitterMu.Unlock()
	if e == nil {
		if !Enabled() {
			return Summary{Drained: true, Complete: true}
		}
		e = activeEmitter()
	}
	return e.finish(timeout)
}

func Payload(kind string, data any) {
	if PayloadEnabled() {
		Record(kind, data)
	}
}

// Stream never changes the original writer's success/closure classification.
// It explicitly reports missing bytes when its observation bound is exhausted.
func Stream(scope, stream string, limit int) io.Writer {
	return &streamObserver{scope: scope, stream: stream, remaining: limit}
}

type streamObserver struct {
	mu        sync.Mutex
	scope     string
	stream    string
	remaining int
	truncated bool
}

func (w *streamObserver) Write(raw []byte) (int, error) {
	if !PayloadEnabled() {
		return len(raw), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(raw)
	if n > w.remaining {
		n = w.remaining
	}
	if n > 0 {
		Record("sdk-stream", map[string]any{"scope": w.scope, "stream": w.stream, "bytes_base64": raw[:n]})
		w.remaining -= n
	}
	if n != len(raw) && !w.truncated {
		w.truncated = true
		Record("observation-incomplete", map[string]any{"scope": w.scope, "stream": w.stream, "truncated": true})
	}
	return len(raw), nil
}

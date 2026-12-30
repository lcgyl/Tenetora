package environmentstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// Codex's hooks/list is an app-server conversation, not an invented CLI
// subcommand. The existing native process owner remains responsible for timeout,
// cancellation and descendants; this adapter owns only bounded JSON lines.
type rpcOutput struct {
	mu       sync.Mutex
	partial  []byte
	total    int
	messages chan map[string]json.RawMessage
	failed   chan struct{}
	err      error
	trace    io.Writer
}

func (r *rpcOutput) Write(raw []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.trace != nil {
		_, _ = r.trace.Write(raw)
	}
	if r.err != nil {
		return 0, r.err
	}
	fail := func(message string) (int, error) {
		r.err = errors.New(message)
		select {
		case r.failed <- struct{}{}:
		default:
		}
		return 0, r.err
	}
	r.total += len(raw)
	if r.total > 1024*1024 {
		return fail("Codex inventory output exceeds bound")
	}
	r.partial = append(r.partial, raw...)
	if len(r.partial) > 128*1024 {
		return fail("Codex response line exceeds bound")
	}
	for {
		index := bytes.IndexByte(r.partial, '\n')
		if index < 0 {
			break
		}
		line := append([]byte{}, r.partial[:index]...)
		r.partial = r.partial[index+1:]
		var fields map[string]json.RawMessage
		if strictjson.Decode(line, &fields) != nil || fields == nil {
			return fail("Codex inventory contains an invalid protocol line")
		}
		select {
		case r.messages <- fields:
		default:
			return fail("Codex inventory message limit exceeded")
		}
	}
	return len(raw), nil
}

func (r *rpcOutput) finalError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	if len(bytes.TrimSpace(r.partial)) != 0 {
		return errors.New("Codex inventory ended with an incomplete protocol line")
	}
	return nil
}

type codexProcessOutcome struct {
	result verification.ProcessResult
	err    error
}

// An app-server is a long-lived metadata session. A completed RPC followed by
// our explicit owned-session cancellation is separate from RunProcess.Passed.
// Ordinary verification still requires Passed, and cleanup is never waived.
func codexMetadataProcessSucceeded(outcome codexProcessOutcome, shutdownIntent bool) bool {
	result := outcome.result
	if !result.ProcessTreeClean || result.StartupError || result.TimedOut {
		return false
	}
	// A natural success may have been frozen before our cancellation attempt
	// but delivered afterward. The handoff timing cannot invalidate it.
	if outcome.err == nil && result.Passed && result.ExitCode == 0 && !result.Cancelled {
		return true
	}
	if !shutdownIntent {
		return false
	}
	if outcome.err != nil && outcome.err != context.Canceled {
		return false // do not accept joined/wrapped I/O or process errors
	}
	return result.Cancelled && (result.ExitCode == -1 || result.ExitCode == 0 || result.OwnsCancellationExit())
}

func finishCodexMetadataSession(parent, query context.Context, cancel context.CancelFunc, done <-chan codexProcessOutcome, metadataComplete bool) (codexProcessOutcome, bool) {
	select {
	case finished := <-done:
		return finished, false // preserve any already-observed natural result
	default:
	}
	alive := parent.Err() == nil && query.Err() == nil
	if deadline, ok := query.Deadline(); ok && !time.Now().Before(deadline) {
		alive = false
	}
	intent := metadataComplete && alive
	// Cancellation owns the process group; close the OS-pipe handles only
	// after RunProcess has confirmed termination and drained its writers.
	cancel()
	return <-done, intent
}
func hostProbeEnvironment(options Options) []string {
	result := []string{}
	for key, value := range options.Environment {
		if !strings.HasPrefix(key, "GIT_") {
			result = append(result, key+"="+value)
		}
	}
	// The app-server runs in the selected project. Preserve the global home
	// selected by the caller before that cwd transition, like the installer.
	if options.Homes.UserHome != "" || options.Environment["CODEX_HOME"] != "" {
		home := toolHome("codex", "global", options.Root, options.Homes, options.Environment)
		result = append(result, "CODEX_HOME="+home)
	}
	return append(result, "CI=1", "NO_COLOR=1")
}
func codexHookInventory(ctx context.Context, options Options) ([]map[string]json.RawMessage, string) {
	return codexHookInventorySnapshot(ctx, options)
}

// Only the private-snapshot adapter calls this process-level protocol helper.
func codexHookInventoryProcess(ctx context.Context, options Options) ([]map[string]json.RawMessage, string) {
	if options.Environment["TENETORA_NATIVE_PLUGINS"] == "0" {
		return nil, "query-disabled"
	}
	binary := executable("codex", options.Environment)
	if binary == "" {
		return nil, "cli-unavailable"
	}
	query, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, "state-unreadable"
	}
	defer reader.Close()
	defer writer.Close()

	scope := fmt.Sprintf("codex-metadata-%d-%d", os.Getpid(), time.Now().UnixNano())
	acceptancetrace.Payload("codex-query", map[string]any{"scope": scope, "binary": binary, "cwd": options.Root,
		"home": SDKEnvironmentValue(options.Environment, "CODEX_HOME")})
	output := &rpcOutput{messages: make(chan map[string]json.RawMessage, 256), failed: make(chan struct{}, 1),
		trace: acceptancetrace.Stream(scope, "stdout", 1024*1024)}
	done := make(chan codexProcessOutcome, 1)
	if err := options.sdkProcesses.begin(); err != nil {
		return nil, QueryRecoveryRequired
	}
	go func() {
		args := []string{binary}
		for _, override := range options.codexMetadataOverrides {
			args = append(args, "-c", override)
		}
		if runtime.GOOS == "windows" {
			// Only the private metadata process suppresses SDK-vendor bundled
			// skill bootstrap. Managed plugin/skill/hook loading stays enabled.
			args = append(args, "-c", "skills.bundled.enabled=false")
		}
		args = append(args, "app-server", "--stdio")
		result, err := verification.RunHostProcess(query, options.Root, args, 8*time.Second, hostProbeEnvironment(options), reader, output,
			io.MultiWriter(io.Discard, acceptancetrace.Stream(scope, "stderr", 1024*1024)))
		options.sdkProcesses.end(result.ProcessTreeClean)
		reader.Close()
		done <- codexProcessOutcome{result, err}
	}()
	closed := false
	shutdownIntent := false
	var finished codexProcessOutcome
	closeAndWait := func(metadataComplete bool) {
		if closed {
			return
		}
		closed = true
		finished, shutdownIntent = finishCodexMetadataSession(ctx, query, cancel, done, metadataComplete)
		observed, captured := finished.result.ObservedProcess()
		acceptancetrace.Record("codex-session-result", map[string]any{"scope": scope, "metadata_complete": metadataComplete,
			"shutdown_intent": shutdownIntent, "result": finished.result, "original_process": observed, "captured": captured,
			"owned_cancellation_exit": finished.result.OwnsCancellationExit(), "process_error": fmt.Sprint(finished.err)})
		writer.Close()
		reader.Close()
	}
	defer func() { closeAndWait(false) }()
	send := func(value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		n, writeErr := writer.Write(raw)
		acceptancetrace.Payload("sdk-rpc-stdin", map[string]any{"scope": scope, "bytes_base64": raw[:n],
			"intended_bytes": len(raw), "written_bytes": n, "error": fmt.Sprint(writeErr)})
		err = writeErr
		return err
	}
	wait := func(id string) (map[string]json.RawMessage, error) {
		for {
			select {
			case <-output.failed:
				return nil, errors.New("Codex metadata output is invalid or exceeds its bound")
			case <-query.Done():
				return nil, query.Err()
			case result := <-done:
				finished = result
				done <- result
				return nil, errors.New("Codex app-server exited before response")
			case message := <-output.messages:
				if string(bytes.TrimSpace(message["id"])) == id {
					return message, nil
				}
			}
		}
	}
	if send(map[string]any{"method": "initialize", "id": 0, "params": map[string]any{"clientInfo": map[string]string{"name": "tenetora", "title": "Tenetora", "version": buildinfo.Version}}}) != nil {
		return nil, "state-unreadable"
	}
	initialized, err := wait("0")
	if err != nil || initialized["error"] != nil {
		return nil, "state-unreadable"
	}
	if send(map[string]any{"method": "initialized", "params": map[string]any{}}) != nil {
		return nil, "state-unreadable"
	}
	if send(map[string]any{"method": "hooks/list", "id": 1, "params": map[string]any{"cwds": []string{options.Root}}}) != nil {
		return nil, "state-unreadable"
	}
	response, err := wait("1")
	if err != nil || response["error"] != nil {
		return nil, "state-unreadable"
	}
	var result map[string]json.RawMessage
	if strictjson.Decode(response["result"], &result) != nil {
		return nil, "invalid"
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(result["data"], &rows) != nil || rows == nil || len(rows) != 1 {
		return nil, "invalid"
	}
	hooks := []map[string]json.RawMessage{}
	for _, row := range rows {
		var cwd string
		if json.Unmarshal(row["cwd"], &cwd) != nil || cwd == "" || cwd != options.Root {
			return nil, "source-mismatch"
		}
		var entries []map[string]json.RawMessage
		var problems []json.RawMessage
		var warnings []json.RawMessage
		if json.Unmarshal(row["errors"], &problems) != nil || problems == nil || json.Unmarshal(row["warnings"], &warnings) != nil || warnings == nil {
			return nil, "invalid"
		}
		if len(problems) > 0 {
			return nil, "state-unreadable"
		}
		if json.Unmarshal(row["hooks"], &entries) != nil || entries == nil {
			return nil, "invalid"
		}
		hooks = append(hooks, entries...)
		if len(hooks) > 1024 {
			return nil, "invalid"
		}
	}
	if ctx.Err() != nil {
		return nil, "cancelled"
	}
	if query.Err() != nil {
		return nil, "state-unreadable"
	}
	if output.finalError() != nil {
		return nil, "invalid"
	}
	closeAndWait(true)
	if ctx.Err() != nil {
		return nil, "cancelled"
	}
	if deadline, ok := query.Deadline(); errors.Is(query.Err(), context.DeadlineExceeded) || ok && !time.Now().Before(deadline) {
		return nil, "state-unreadable"
	}
	if output.finalError() != nil {
		return nil, "invalid"
	}
	if !codexMetadataProcessSucceeded(finished, shutdownIntent) {
		return nil, "cleanup-unavailable"
	}
	return hooks, "present"
}
func trustedCodexHooks(rows []map[string]json.RawMessage) bool {
	found := false
	for _, row := range rows {
		if stringField(row, "pluginId") != "tenetora@tenetora-local" {
			continue
		}
		found = true
		enabled := hookEnabled(row)
		trust := strings.ToLower(stringField(row, "trustStatus"))
		if !enabled || trust != "trusted" && trust != "managed" {
			return false
		}
	}
	return found
}

func hookEnabled(entry map[string]json.RawMessage) bool {
	raw, present := entry["enabled"]
	if !present {
		return true
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	var enabled bool
	return json.Unmarshal(raw, &enabled) == nil && enabled
}
func completeCodexRuntime(ctx context.Context, row *ToolInstall, options Options, runtime Runtime) {
	rows, status := codexHookInventory(ctx, options)
	completeMaterializedCodex(row, options, runtime, rows, status)
}

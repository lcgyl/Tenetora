package verification

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/evidence"
	"github.com/lcgyl/tenetora/internal/source"
)

type ProcessResult struct {
	ExitCode              int  `json:"exit_code"`
	TimedOut              bool `json:"timed_out"`
	Cancelled             bool `json:"cancelled"`
	StartupError          bool `json:"startup_error"`
	ProcessTreeClean      bool `json:"process_tree_clean"`
	Passed                bool `json:"passed"`
	observation           *ProcessObservation
	cancellationQualified bool
}

// ProcessObservation is a copy of facts captured from the original Windows
// process/Job handles. JSON ProcessResult data cannot reconstruct this witness.
type ProcessObservation struct {
	PID                 uint32 `json:"pid"`
	CreatedFiletime     uint64 `json:"created_filetime"`
	ExitedFiletime      uint64 `json:"exited_filetime"`
	Assigned            bool   `json:"assigned"`
	Resumed             bool   `json:"resumed"`
	OwnedCancellation   bool   `json:"owned_cancellation"`
	AbortExitCode       int    `json:"abort_exit_code"`
	JobEmpty            bool   `json:"job_empty"`
	ProcessHandleClosed bool   `json:"process_handle_closed"`
	JobHandleClosed     bool   `json:"job_handle_closed"`
}

func (r ProcessResult) ObservedProcess() (ProcessObservation, bool) {
	if r.observation == nil {
		return ProcessObservation{}, false
	}
	return *r.observation, true
}

// OwnsCancellationExit never turns cancellation into a passed verification.
// Only the live producer can attach the original-handle observation.
func (r ProcessResult) OwnsCancellationExit() bool {
	return r.cancellationQualified && r.cancellationObservationMatches()
}

func (r ProcessResult) cancellationObservationMatches() bool {
	o := r.observation
	return o != nil && o.PID != 0 && o.CreatedFiletime != 0 && o.Assigned && o.Resumed &&
		o.OwnedCancellation && o.JobEmpty && o.ProcessHandleClosed && o.JobHandleClosed &&
		r.ExitCode == o.AbortExitCode && r.Cancelled && !r.TimedOut && !r.StartupError && r.ProcessTreeClean && !r.Passed
}

// RunProcess is the native owned-process boundary without a verification
// receipt or state write. User custom guardrails share the same group cleanup
// as observed checks; their execution is not a completion claim. A non-nil error
// reports a refusal before process creation, so ProcessTreeClean is true while
// Passed remains false. Started processes report their observed cleanup result.
func RunProcess(ctx context.Context, root string, argv []string, timeout time.Duration, env []string, stdin io.Reader, stdout, stderr io.Writer) (ProcessResult, error) {
	return runOwnedProcess(ctx, root, argv, timeout, env, stdin, stdout, stderr, false)
}

// RunHostProcess bounds the complete owned host-SDK lifecycle. On POSIX only,
// a successful root may await natural group quiescence before returning. It is
// not the boundary for arbitrary verification commands or custom hooks.
// Cancellation and forced cleanup never become success; Windows retains its Job contract.
func RunHostProcess(ctx context.Context, root string, argv []string, timeout time.Duration, env []string, stdin io.Reader, stdout, stderr io.Writer) (ProcessResult, error) {
	return runOwnedProcess(ctx, root, argv, timeout, env, stdin, stdout, stderr, true)
}

func runOwnedProcess(ctx context.Context, root string, argv []string, timeout time.Duration, env []string, stdin io.Reader, stdout, stderr io.Writer, natural bool) (ProcessResult, error) {
	if err := ctx.Err(); err != nil {
		return ProcessResult{ProcessTreeClean: true}, err
	}
	if err := executionSupported(); err != nil {
		return ProcessResult{ProcessTreeClean: true}, err
	}
	if _, err := evidence.CommandDigest(argv); err != nil {
		return ProcessResult{ProcessTreeClean: true}, err
	}
	if timeout <= 0 || timeout > 24*time.Hour {
		return ProcessResult{ProcessTreeClean: true}, errors.New("process timeout is outside its supported range")
	}
	child, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(child, argv[0], argv[1:]...)
	if env == nil {
		env = source.RepositoryEnv()
	}
	command.Dir, command.Env, command.Stdin = root, env, stdin
	stdout, stderr = processWriteSink(stdout), processWriteSink(stderr)
	command.Stdout, command.Stderr = stdout, stderr
	control, runErr := runPreparedProcess(child, command)
	var clean bool
	var cleanErr error
	if child.Err() != nil {
		clean, cleanErr = control.finish(true)
	} else if natural {
		clean, cleanErr = control.finishNatural()
	} else {
		clean, cleanErr = control.finish(false)
	}
	result := ProcessResult{ExitCode: 0, TimedOut: errors.Is(child.Err(), context.DeadlineExceeded), Cancelled: errors.Is(child.Err(), context.Canceled), StartupError: processStartupFailed(command, runErr), ProcessTreeClean: clean && cleanErr == nil}
	if command.ProcessState != nil {
		result.ExitCode = command.ProcessState.ExitCode()
	} else if runErr != nil {
		result.ExitCode = -1
	}
	if child.Err() != nil && result.ExitCode == 0 {
		result.ExitCode = -1
	}
	result.Passed = runErr == nil && child.Err() == nil && result.ProcessTreeClean
	result.observation = control.observedProcess()
	result.cancellationQualified = result.cancellationObservationMatches()
	if acceptancetrace.Enabled() {
		observed, captured := result.ObservedProcess()
		data := map[string]any{"result": result, "original_process": observed, "captured": captured,
			"owned_cancellation_exit": result.OwnsCancellationExit()}
		if acceptancetrace.PayloadEnabled() {
			data["requested_argv"], data["actual_argv"], data["cwd"] = argv, command.Args, root
			data["environment_keys"], data["selected_environment"] = processEnvironmentFacts(command.Environ())
			data["environment_basis"] = "exec.Cmd.Environ"
			data["timeout_nanoseconds"] = int64(timeout)
		}
		acceptancetrace.Record("process-result", data)
	}
	if result.StartupError && stderr != nil {
		// SDK consumers already bound and redact stderr. Preserve an explicit
		// startup refusal instead of presenting it as an empty SDK response.
		_, _ = io.WriteString(stderr, runErr.Error())
	}
	return result, nil
}

// Only these path values accompany the otherwise name-only environment list.
// Caller additionally requires the isolated-profile payload gate.
func processEnvironmentFacts(environment []string) ([]string, map[string]string) {
	keys := make([]string, 0, len(environment))
	selected := map[string]string{}
	for _, item := range environment {
		key, value, found := strings.Cut(item, "=")
		if !found {
			continue
		}
		keys = append(keys, key)
		switch strings.ToUpper(key) {
		case "HOME", "USERPROFILE", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "TMPDIR", "TMP", "TEMP", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TENETORA_HOME", "TENETORA_REGISTRY_HOME", "AGENT_SKILLS_HOME":
			selected[key] = value
		}
	}
	sort.Strings(keys)
	return keys, selected
}

// Keep actual files available to exec's native stdio setup. Other sinks must
// receive every byte through Write: promoted ReadFrom or WriteString methods
// can otherwise bypass the caller's size limit or synchronization. Value
// wrappers preserve equality for a shared comparable stdout/stderr sink.
func processWriteSink(sink io.Writer) io.Writer {
	if sink == nil {
		return nil
	}
	if _, file := sink.(*os.File); file {
		return sink
	}
	return struct{ io.Writer }{sink}
}

// A suspended Windows process can be created and reaped without ever running.
// Preserve that startup failure even when Wait recorded its termination status.
func processStartupFailed(command *exec.Cmd, err error) bool {
	if err == nil {
		return false
	}
	var failure interface{ StartupFailure() bool }
	return command.ProcessState == nil || errors.As(err, &failure) && failure.StartupFailure()
}

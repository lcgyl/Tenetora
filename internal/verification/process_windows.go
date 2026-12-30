//go:build windows

package verification

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const windowsCreateSuspended = 0x00000004
const windowsKillOnJobClose = 0x00002000
const windowsProcessRights = 0x1000 | 0x0800 | 0x0100 | 0x0001 | 0x00100000
const windowsAbortedExit = 995

var processKernel = syscall.NewLazyDLL("kernel32.dll")
var processCreateJob = processKernel.NewProc("CreateJobObjectW")
var processSetJob = processKernel.NewProc("SetInformationJobObject")
var processAssignJob = processKernel.NewProc("AssignProcessToJobObject")
var processTerminateJob = processKernel.NewProc("TerminateJobObject")
var processQueryJob = processKernel.NewProc("QueryInformationJobObject")
var processResume = syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess")

type windowsJobBasicLimits struct {
	ProcessUserTime, JobUserTime         int64
	Flags                                uint32
	MinimumWorkingSet, MaximumWorkingSet uintptr
	ActiveProcessLimit                   uint32
	Affinity                             uintptr
	PriorityClass, SchedulingClass       uint32
}
type windowsJobLimits struct {
	Basic                                                      windowsJobBasicLimits
	IO                                                         [6]uint64
	ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory uintptr
}
type windowsJobAccounting struct {
	UserTime, KernelTime, PeriodUserTime, PeriodKernelTime           int64
	PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses uint32
}

type windowsProcessStartError struct{ cause error }

func (e *windowsProcessStartError) Error() string {
	return "owned Windows process could not start: " + e.cause.Error()
}
func (e *windowsProcessStartError) Unwrap() error      { return e.cause }
func (*windowsProcessStartError) StartupFailure() bool { return true }

// One unnamed noninherited Job holds only this command and descendants. The
// child starts suspended and cannot execute before its original process handle
// is assigned; no PID enumeration or executable-path ownership is used.
type processControl struct {
	mu                sync.Mutex
	command           *exec.Cmd
	job, original     syscall.Handle
	assigned, stopped bool
	terminationErr    error
	observation       ProcessObservation
}

func executionSupported() error { return nil }
func processBOOL(value uintptr, err error) error {
	if value != 0 {
		return nil
	}
	if err == nil || errors.Is(err, syscall.Errno(0)) {
		return syscall.EINVAL
	}
	return err
}

// Fault hooks are local test seams only. They cannot come from a CLI,
// environment, serialization or production caller.
type windowsProcessHooks struct {
	beforeAssign, beforeResume                           func() error
	beforeOriginalPublication, beforeCancel, afterCancel func()
}

func runPreparedProcess(ctx context.Context, command *exec.Cmd) (*processControl, error) {
	return runWindowsPreparedProcess(ctx, command, nil)
}
func runWindowsPreparedProcess(ctx context.Context, command *exec.Cmd, hooks *windowsProcessHooks) (*processControl, error) {
	p := &processControl{command: command}
	var script *windowsScriptInvocation
	if ext := strings.ToLower(filepath.Ext(command.Path)); ext == ".cmd" || ext == ".bat" {
		fallback, err := windowsSystemCommandProcessor()
		if err != nil {
			return p, &windowsProcessStartError{err}
		}
		invocation, err := prepareWindowsScriptInvocation(command.Path, command.Args[1:], command.Dir, command.Env, fallback)
		if err != nil {
			return p, &windowsProcessStartError{err}
		}
		script = &invocation
	}
	fail := func(err error) (*processControl, error) {
		if command.Process != nil {
			if p.assigned {
				p.terminationErr = errors.Join(p.terminationErr, p.terminate())
			} else {
				killErr := command.Process.Kill()
				if errors.Is(killErr, os.ErrProcessDone) {
					killErr = nil
				}
				p.terminationErr = errors.Join(p.terminationErr, killErr)
			}
			waitErr := command.Wait()
			if command.ProcessState == nil {
				p.terminationErr = errors.Join(p.terminationErr, waitErr)
			} else {
				p.stopped = true
			}
		}
		return p, &windowsProcessStartError{err}
	}
	if err := processCreateJob.Find(); err != nil {
		return fail(err)
	}
	if err := processSetJob.Find(); err != nil {
		return fail(err)
	}
	if err := processAssignJob.Find(); err != nil {
		return fail(err)
	}
	if err := processQueryJob.Find(); err != nil {
		return fail(err)
	}
	if err := processTerminateJob.Find(); err != nil {
		return fail(err)
	}
	if err := processResume.Find(); err != nil {
		return fail(err)
	}
	job, _, callErr := processCreateJob.Call(0, 0)
	if job == 0 {
		return fail(processBOOL(job, callErr))
	}
	p.job = syscall.Handle(job)
	limits := windowsJobLimits{}
	limits.Basic.Flags = windowsKillOnJobClose
	ok, _, callErr := processSetJob.Call(job, 9, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits))
	runtime.KeepAlive(&limits)
	if err := processBOOL(ok, callErr); err != nil {
		return fail(err)
	}
	if command.SysProcAttr != nil {
		return fail(errors.New("preconfigured process attributes cannot enter owned Windows execution"))
	}
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windowsCreateSuspended}
	if script != nil {
		command.Path, command.Args = script.processor, script.args
		command.SysProcAttr.CmdLine = script.commandLine
	}
	command.Cancel = func() error {
		if hooks != nil && hooks.beforeCancel != nil {
			hooks.beforeCancel()
		}
		err := p.cancelOwned()
		if hooks != nil && hooks.afterCancel != nil {
			hooks.afterCancel()
		}
		return err
	}
	command.WaitDelay = time.Second
	if err := command.Start(); err != nil {
		return fail(err)
	}
	// Cmd.Process retains the original live process object. Its PID cannot be
	// recycled while that handle is held; retain our own handle before Wait.
	original, err := syscall.OpenProcess(windowsProcessRights, false, uint32(command.Process.Pid))
	if err != nil {
		return fail(err)
	}
	p.mu.Lock()
	if hooks != nil && hooks.beforeOriginalPublication != nil {
		hooks.beforeOriginalPublication()
	}
	p.original = original
	p.observation.PID = uint32(command.Process.Pid)
	var created, exited, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(original, &created, &exited, &kernel, &user); err == nil {
		p.observation.CreatedFiletime = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return fail(err)
	}
	if hooks != nil && hooks.beforeAssign != nil {
		if err := hooks.beforeAssign(); err != nil {
			p.mu.Unlock()
			return fail(err)
		}
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return fail(err)
	}
	ok, _, callErr = processAssignJob.Call(job, uintptr(original))
	if err := processBOOL(ok, callErr); err != nil {
		p.mu.Unlock()
		return fail(err)
	}
	p.assigned = true
	p.observation.Assigned = true
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return fail(err)
	}
	if hooks != nil && hooks.beforeResume != nil {
		if err := hooks.beforeResume(); err != nil {
			p.mu.Unlock()
			return fail(err)
		}
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return fail(err)
	}
	status, _, _ := processResume.Call(uintptr(original))
	if int32(status) < 0 {
		p.mu.Unlock()
		return fail(fmt.Errorf("NtResumeProcess status 0x%08x", uint32(status)))
	}
	p.observation.Resumed = true
	p.mu.Unlock()
	return p, command.Wait()
}
func (p *processControl) terminate() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.terminateLocked()
}

// Generic reclamation also terminates a Job. Only command.Cancel may attach
// cancellation provenance, and only while its original resumed root is live.
func (p *processControl) cancelOwned() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	live := p.assigned && p.observation.Resumed && p.original != 0
	if live {
		state, err := syscall.WaitForSingleObject(p.original, 0)
		live = err == nil && state == syscall.WAIT_TIMEOUT
	}
	var rootErr error
	if live {
		// An empty Job can report successful termination after a natural root
		// exit. Require a successful operation on the original root handle.
		rootErr = syscall.TerminateProcess(p.original, windowsAbortedExit)
	}
	jobErr := p.terminateLocked()
	if live && rootErr == nil && jobErr == nil {
		p.observation.OwnedCancellation = true
		p.observation.AbortExitCode = windowsAbortedExit
		return nil
	}
	if !live || rootErr != nil {
		if p.original != 0 {
			state, err := syscall.WaitForSingleObject(p.original, 0)
			if err == nil && state == syscall.WAIT_OBJECT_0 && jobErr == nil {
				return os.ErrProcessDone
			}
		}
	}
	return errors.Join(rootErr, jobErr)
}

func (p *processControl) terminateLocked() error {
	if p.job == 0 {
		return os.ErrProcessDone
	}
	if !p.assigned {
		if p.command.Process == nil {
			return os.ErrProcessDone
		}
		return p.command.Process.Kill() // The original child is still suspended.
	}
	ok, _, err := processTerminateJob.Call(uintptr(p.job), windowsAbortedExit)
	if failure := processBOOL(ok, err); failure != nil {
		// Kill the exact original root even when Job termination is uncertain,
		// so Wait remains bounded. The Job is still queried and closed later.
		killErr := p.command.Process.Kill()
		if errors.Is(killErr, os.ErrProcessDone) {
			killErr = nil
		}
		return errors.Join(failure, killErr)
	}
	return nil
}
func (p *processControl) active() (uint32, error) {
	var facts windowsJobAccounting
	ok, _, err := processQueryJob.Call(uintptr(p.job), 1, uintptr(unsafe.Pointer(&facts)), unsafe.Sizeof(facts), 0)
	runtime.KeepAlive(&facts)
	if err := processBOOL(ok, err); err != nil {
		return 0, err
	}
	if facts.ActiveProcesses == 0 {
		p.mu.Lock()
		p.observation.JobEmpty = true
		p.mu.Unlock()
	}
	return facts.ActiveProcesses, nil
}
func (p *processControl) close() (returned error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.original != 0 {
		var created, exited, kernel, user syscall.Filetime
		if err := syscall.GetProcessTimes(p.original, &created, &exited, &kernel, &user); err == nil {
			p.observation.ExitedFiletime = uint64(exited.HighDateTime)<<32 | uint64(exited.LowDateTime)
		}
		err := syscall.CloseHandle(p.original)
		p.observation.ProcessHandleClosed = err == nil
		returned = errors.Join(returned, err)
		p.original = 0
	}
	if p.job != 0 {
		err := syscall.CloseHandle(p.job)
		p.observation.JobHandleClosed = err == nil
		returned = errors.Join(returned, err)
		p.job = 0
	}
	return returned
}

func (p *processControl) observedProcess() *ProcessObservation {
	p.mu.Lock()
	defer p.mu.Unlock()
	value := p.observation
	return &value
}
func (p *processControl) finish(cancelled bool) (clean bool, returned error) {
	defer func() {
		if err := p.close(); err != nil {
			clean = false
			returned = errors.Join(returned, err)
		}
	}()
	if p.job == 0 {
		return p.command.Process == nil, p.terminationErr
	}
	if !p.assigned {
		return p.command.Process == nil || p.stopped, p.terminationErr
	}
	active, err := p.active()
	if err != nil {
		return false, errors.Join(err, p.terminate())
	}
	if active == 0 {
		return p.terminationErr == nil, p.terminationErr
	}
	// Natural parent-zero with surviving children is always unclean, even if
	// reclamation subsequently succeeds. Cancellation cannot become a pass.
	if err := p.terminate(); err != nil {
		return false, err
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		active, err = p.active()
		if err != nil {
			return false, err
		}
		if active == 0 {
			return cancelled && p.terminationErr == nil, p.terminationErr
		}
		if !time.Now().Before(deadline) {
			return false, errors.New("owned Windows Job termination was not observed within its bound")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func windowsSystemCommandProcessor() (string, error) {
	proc := processKernel.NewProc("GetSystemDirectoryW")
	if err := proc.Find(); err != nil {
		return "", err
	}
	buffer := make([]uint16, 32768)
	size, _, err := proc.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	runtime.KeepAlive(buffer)
	if size == 0 {
		return "", processBOOL(size, err)
	}
	if size >= uintptr(len(buffer)) {
		return "", errors.New("Windows system directory exceeds its bound")
	}
	return filepath.Join(syscall.UTF16ToString(buffer[:size]), "cmd.exe"), nil
}

// Host calls retain the same original-handle Job completion contract.
func (p *processControl) finishNatural() (bool, error) { return p.finish(false) }

//go:build darwin || linux

package verification

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func executionSupported() error { return nil }
func prepareProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error {
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = time.Second
}

// Arbitrary commands may not leave owned background work after root exit.
// Reclaim immediately; termination can never turn the command into success.
func finishProcess(command *exec.Cmd) (bool, error) {
	if command.Process == nil {
		return true, nil
	}
	err := syscall.Kill(-command.Process.Pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	err = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	return false, err
}

var errGroupObservationExpired = errors.New("process-group observation exceeded its confirmation window")

// Root exit may precede the group's natural disappearance. Confirm absence
// within one bounded, read-only window before reclaiming persistent work.
// A termination attempt or unconfirmed group can never become a passed run.
func finishNaturalProcess(command *exec.Cmd) (bool, error) {
	if command.Process == nil {
		return true, nil
	}
	var deadline time.Time
	return naturalGroupCleanup(func(signal syscall.Signal) error {
		err := syscall.Kill(-command.Process.Pid, signal)
		if signal == 0 && errors.Is(err, syscall.ESRCH) && !deadline.IsZero() && !time.Now().Before(deadline) {
			return errGroupObservationExpired
		}
		return err
	}, func() bool {
		if deadline.IsZero() {
			deadline = time.Now().Add(250 * time.Millisecond)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		interval := 5 * time.Millisecond
		if remaining < interval {
			interval = remaining
		}
		timer := time.NewTimer(interval)
		<-timer.C
		return time.Now().Before(deadline)
	})
}

func naturalGroupCleanup(signal func(syscall.Signal) error, pause func() bool) (bool, error) {
	err := signal(0)
	if errors.Is(err, syscall.ESRCH) {
		return true, nil
	}
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false, err
	}
	var permissionErr error
	if errors.Is(err, syscall.EPERM) {
		permissionErr = err
	}
	for pause() {
		err = signal(0)
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		if errors.Is(err, syscall.EPERM) {
			permissionErr = err
		} else if err != nil {
			return false, errors.Join(permissionErr, err)
		}
	}
	if permissionErr != nil {
		return false, errors.Join(permissionErr, errGroupObservationExpired)
	}
	// Permission was never unknown, but the original group is still visible.
	// Reclaim it without turning forced completion into command success.
	err = signal(syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	return false, err
}

// A cancelled child is never a passed run. Its already-killed group may still
// exist briefly while the OS reaps descendants; only observed ESRCH confirms
// cleanup. Natural completion above is accepted only before any termination.
func finishCancelledProcess(command *exec.Cmd) (bool, error) {
	if command.Process == nil {
		return true, nil
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	return cancellationGroupCleanup(func(signal syscall.Signal) error {
		return syscall.Kill(-command.Process.Pid, signal)
	}, func() bool {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		interval := 5 * time.Millisecond
		if remaining < interval {
			interval = remaining
		}
		timer := time.NewTimer(interval)
		<-timer.C
		return time.Now().Before(deadline)
	})
}

func cancellationGroupCleanup(signal func(syscall.Signal) error, pause func() bool) (bool, error) {
	err := signal(0)
	if errors.Is(err, syscall.ESRCH) {
		return true, nil
	}
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false, err
	}
	if err == nil {
		err = signal(syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		if err != nil && !errors.Is(err, syscall.EPERM) {
			return false, err
		}
	}
	// EPERM is unknown, never absence. After permission becomes unknown we
	// send no further kill, even if a later probe reports a visible group.
	// Only a subsequent ESRCH within the original bound confirms cleanup.
	for pause() {
		err = signal(0)
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		if err != nil && !errors.Is(err, syscall.EPERM) {
			return false, err
		}
	}
	if err != nil {
		return false, err
	}
	return false, errors.New("cancelled process-group termination is not confirmed within its bound")
}

// Both APIs own the same process group. Arbitrary checks finish strictly;
// explicit host calls may await natural quiescence. Cancellation is shared.
type processControl struct{ command *exec.Cmd }

func (*processControl) observedProcess() *ProcessObservation { return nil }

func runPreparedProcess(_ context.Context, command *exec.Cmd) (*processControl, error) {
	prepareProcess(command)
	return &processControl{command: command}, command.Run()
}
func (p *processControl) finish(cancelled bool) (bool, error) {
	if cancelled {
		return finishCancelledProcess(p.command)
	}
	return finishProcess(p.command)
}

func (p *processControl) finishNatural() (bool, error) {
	return finishNaturalProcess(p.command)
}

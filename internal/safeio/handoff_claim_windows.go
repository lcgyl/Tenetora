package safeio

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

func windowsHandoffCreatedProcess(child *os.Process) (identity WindowsHandoffProcess, returned error) {
	if child == nil {
		return identity, ErrChanged
	}
	handle, err := syscall.OpenProcess(0x1000, false, uint32(child.Pid))
	if err != nil {
		return identity, err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(handle)) }()
	actual, err := windowsStoreProcessIdentity(handle)
	return WindowsHandoffProcess{actual.pid, actual.created}, err
}

// This is startup authorization, not occupation waiting. No budget is consumed
// until the original owner has durably granted this actual child its transfer.
func windowsWaitHandoffGrant(ctx context.Context, parent, proceed syscall.Handle) error {
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		status, err := syscall.WaitForSingleObject(proceed, 100)
		if err != nil {
			return err
		}
		if status == syscall.WAIT_OBJECT_0 {
			return nil
		}
		if status != syscall.WAIT_TIMEOUT {
			return ErrChanged
		}
		status, err = syscall.WaitForSingleObject(parent, 0)
		if err != nil {
			return err
		}
		if status != syscall.WAIT_TIMEOUT {
			return errors.New("handoff parent ended before child grant; reservation preserved")
		}
		select {
		case <-deadline.C:
			return errors.New("original owner did not grant child before startup deadline")
		default:
		}
	}
}

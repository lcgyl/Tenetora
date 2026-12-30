//go:build windows

package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	windowsMutexAllAccess = 0x001f0001
	windowsMutexAccess    = windowsReadControl | windowsSynchronize | 1 // MUTEX_MODIFY_STATE
)

// In-process same-package release observations; production contexts have none.
type windowsFixedGateHooksKey struct{}
type windowsFixedGateHooks struct {
	beforeWait         func()
	beforeParentClose  func(*os.File)
	beforeMutexClose   func(syscall.Handle)
	beforeMutexRelease func(syscall.Handle)
}

// Global selects one kernel namespace across Windows sessions. Every spelling
// comes from the retained directory's real volume and 128-bit ID, never from a
// caller pathname, session ID, environment token or generated per-process ID.
func windowsFixedGateName(id windowsIdentity) string {
	return `Global\tenetora-fixed-` + id.String()
}

func windowsMutexDescriptor(user *syscall.SID) (unsafe.Pointer, error) {
	if user == nil {
		return nil, os.ErrInvalid
	}
	text, err := user.String()
	if err != nil || !strings.HasPrefix(text, "S-1-") {
		return nil, errors.Join(err, errors.New("invalid Windows mutex owner SID"))
	}
	return windowsDescriptor("O:" + text + "D:P(A;;0x001f0001;;;" + text + ")")
}

// Reads conservatively use the same exclusive gate as writes. The owning
// goroutine locks its OS thread from wait through ReleaseMutex. A dedicated
// owner also lets the returned idempotent release be called from any goroutine
// without releasing a thread-owned mutex from the wrong Windows thread.
func nativeFixedGate(ctx context.Context, directory *os.Root, exclusive bool) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, id, user, err := windowsSelectGate(directory)
	if err != nil {
		return nil, err
	}
	ready := make(chan error)
	request := make(chan struct{})
	done := make(chan struct{})
	var completed error // Published by close(done), including post-acquire cleanup.
	go func() {
		completed = windowsRunFixedGate(ctx, file, id, user, ready, request)
		close(done)
	}()
	select {
	case err := <-ready:
		if err != nil {
			<-done
			return nil, errors.Join(err, completed)
		}
	case <-done:
		// Acquisition failed. No post-acquire result is sent to ready after
		// its receiver has moved on to release.
		if completed == nil {
			completed = ErrChanged
		}
		return nil, completed
	}
	var once sync.Once
	return func() error {
		once.Do(func() { close(request) })
		<-done // Native unlock/close completes before release returns.
		return gateCompletionError(completed)
	}, nil
}

func windowsSelectGate(directory *os.Root) (*os.File, windowsIdentity, *syscall.SID, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, windowsIdentity{}, nil, err
	}
	file, id, err := windowsPinnedDirectory(directory)
	return file, id, user, err
}

func windowsRunFixedGate(ctx context.Context, parent *os.File, id windowsIdentity, user *syscall.SID, ready chan<- error, request <-chan struct{}) (returned error) {
	hooks, _ := ctx.Value(windowsFixedGateHooksKey{}).(*windowsFixedGateHooks)
	runtime.LockOSThread()
	threadClean := true
	defer func() {
		if threadClean {
			runtime.UnlockOSThread()
		}
	}()
	defer func() {
		if hooks != nil && hooks.beforeParentClose != nil {
			hooks.beforeParentClose(parent)
		}
		returned = errors.Join(returned, parent.Close())
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	effective, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	equal, err := windowsEqualSID(user, effective)
	if err != nil || !equal {
		return errors.Join(err, errors.New("Windows gate actor changed before acquisition"))
	}
	descriptor, err := windowsMutexDescriptor(user)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	name, err := syscall.UTF16PtrFromString(windowsFixedGateName(id))
	if err != nil {
		return err
	}
	create, err := windowsProc("kernel32.dll", "CreateMutexExW")
	if err != nil {
		return err
	}
	release, err := windowsProc("kernel32.dll", "ReleaseMutex")
	if err != nil {
		return err
	}
	attributes := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: uintptr(descriptor)}
	r, _, callErr := create.Call(uintptr(unsafe.Pointer(&attributes)), uintptr(unsafe.Pointer(name)), 0, windowsMutexAccess)
	runtime.KeepAlive(attributes)
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(name)
	if r == 0 {
		return windowsBOOLFailure(callErr)
	}
	handle := syscall.Handle(r)
	defer func() {
		if hooks != nil && hooks.beforeMutexClose != nil {
			hooks.beforeMutexClose(handle)
		}
		returned = errors.Join(returned, syscall.CloseHandle(handle))
	}()
	owned := false
	defer func() {
		if owned {
			if hooks != nil && hooks.beforeMutexRelease != nil {
				hooks.beforeMutexRelease(handle)
			}
			if r, _, releaseErr := release.Call(uintptr(handle)); r == 0 {
				returned = errors.Join(returned, windowsBOOLFailure(releaseErr))
				// A release failure cannot return an owning thread to Go's pool.
				// Returning while still locked retires this thread, so the kernel
				// abandons its mutex. No business decision is inferred from that.
				threadClean = false
			}
		}
	}()
	if err := syscall.SetHandleInformation(handle, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		return err
	}
	if err := windowsValidatePrivateObject(handle, 6, user, windowsMutexAllAccess); err != nil {
		return err // Existing objects are checked, never adopted or repaired.
	}
	if hooks != nil && hooks.beforeWait != nil {
		hooks.beforeWait()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		status, err := syscall.WaitForSingleObject(handle, 0)
		if err != nil {
			return err
		}
		switch status {
		case syscall.WAIT_OBJECT_0, syscall.WAIT_ABANDONED:
			// Both statuses grant ownership. Abandonment merely allows the
			// ordinary recovery checks under exclusion, never a commit claim.
			owned = true
			actual, err := windowsHandleIdentity(parent, true)
			if err != nil || actual != id {
				return errors.Join(ErrChanged, err)
			}
			if err := windowsValidatePrivateObject(handle, 6, user, windowsMutexAllAccess); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			ready <- nil
			<-request
			return nil
		case syscall.WAIT_TIMEOUT:
			if time.Now().After(deadline) {
				return ErrFixedBusy
			}
		default:
			return errors.New("Windows mutex returned an unsupported wait status")
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

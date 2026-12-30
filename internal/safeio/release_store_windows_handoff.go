//go:build windows

package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type windowsStoreProcess struct {
	pid     uint32
	created uint64
}

func windowsStoreProcessIdentity(handle syscall.Handle) (windowsStoreProcess, error) {
	var created, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(handle, &created, &exit, &kernel, &user); err != nil {
		return windowsStoreProcess{}, err
	}
	proc, err := windowsProc("kernel32.dll", "GetProcessId")
	if err != nil {
		return windowsStoreProcess{}, err
	}
	pid, _, callErr := proc.Call(uintptr(handle))
	if pid == 0 {
		return windowsStoreProcess{}, windowsBOOLFailure(callErr)
	}
	return windowsStoreProcess{uint32(pid), uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)}, nil
}
func windowsStoreOwner() (windowsStoreProcess, error) {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return windowsStoreProcess{}, err
	}
	return windowsStoreProcessIdentity(h)
}

// StartWindowsReleaseStoreHandoff starts only the immutable executable selected
// by the authenticated pending journal. A real inheritable process handle binds
// parent creation identity and lifetime; PID alone is never a wait predicate.
// The child runs the private dispatcher, waits for this parent to exit, and
// independently validates every fixed record and selected filesystem object.
// nulStdio opens three independent NUL-device handles so the deferred worker
// does not inherit the launcher's console or pipe handles, which would keep the
// parent's output streams open after the launcher exits. The caller owns these
// handles and must close them only after StartProcess has returned, because the
// runtime duplicates them into the child during that call.
func nulStdio() ([]*os.File, error) {
	files := make([]*os.File, 0, 3)
	fail := func(cause error) ([]*os.File, error) {
		var joined error
		for _, file := range files {
			joined = errors.Join(joined, file.Close())
		}
		return nil, errors.Join(cause, joined)
	}
	for index := 0; index < 3; index++ {
		nul, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			return fail(fmt.Errorf("nul stdio %d: %w", index, err))
		}
		files = append(files, nul)
	}
	return files, nil
}

func closeStdio(files []*os.File) error {
	var returned error
	for _, file := range files {
		if file != nil {
			returned = errors.Join(returned, file.Close())
		}
	}
	return returned
}

// The caller owns these NUL handles until StartProcess completes their native
// duplication. A child and a close error can coexist; neither fact is erased.
func startWindowsHandoffProcess(executable string, argv []string, attributes *os.ProcAttr) (*os.Process, error) {
	stdio, err := nulStdio()
	if err != nil {
		return nil, err
	}
	selected := *attributes
	selected.Files = stdio
	child, launchErr := os.StartProcess(executable, argv, &selected)
	return child, errors.Join(launchErr, closeStdio(stdio))
}

// Test-only boundaries; production callers cannot provide these hooks.
type windowsStoreHandoffHooks struct {
	beforeWorkerSeal func() error
	beforeStart      func() error
}

func (s *Store) StartWindowsReleaseStoreHandoff(ctx context.Context, operation, recordSHA string) error {
	return s.startWindowsReleaseStoreHandoff(ctx, operation, recordSHA, nil)
}

func (s *Store) startWindowsReleaseStoreHandoff(ctx context.Context, operation, recordSHA string, hooks *windowsStoreHandoffHooks) (returned error) {
	started := false
	defer func() {
		if returned != nil {
			returned = &WindowsReleaseStoreHandoffError{Started: started, Cause: returned}
		}
	}()
	authority, owned := ctx.Value(windowsHandoffAuthorityKey{}).(WindowsHandoffAuthority)
	if owned && (authority.Issue == nil || len(authority.Reference) == 0) {
		return errors.New("original handoff issuer missing; pending transaction preserved")
	}
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return fmt.Errorf("handoff session: %w", err)
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	r, journal, err := t.readRecord(ctx)
	if err != nil {
		return fmt.Errorf("handoff record: %w", err)
	}
	if r.Operation != operation || contentDigest(journal.raw) != recordSHA {
		return ErrChanged
	}
	owner, err := windowsStoreOwner()
	if err != nil {
		return err
	}
	lock, err := s.LockExisting(ctx, windowsStoreLock)
	if err != nil {
		return fmt.Errorf("handoff lock: %w", err)
	}
	defer func() { returned = errors.Join(returned, lock()) }()
	if r.OwnerPID != owner.pid || r.OwnerCreated != owner.created {
		alive, e := windowsStoreProcessAlive(windowsStoreProcess{r.OwnerPID, r.OwnerCreated})
		if e != nil || alive {
			return errors.Join(errors.New("another live owner controls the pending activation"), e)
		}
	}
	if err := t.verifyTransaction(ctx, r, journal); err != nil {
		return fmt.Errorf("handoff original native record: %w", err)
	}
	var allocation *windowsOccupationReservation
	var budgetTicket WindowsOccupationTransfer
	startAttempted := false
	if owned {
		ctx = WithWindowsOccupationBudget(ctx)
		budget, e := windowsOccupationFromContext(ctx)
		if e != nil {
			return e
		}
		budgetTicket, allocation, err = budget.reserve()
		if err != nil {
			return err
		}
		defer func() {
			if !startAttempted {
				returned = errors.Join(returned, allocation.cancel())
			}
		}()
	}
	if err = t.clearHandoff(ctx, r, contentDigest(journal.raw), true); err != nil {
		return fmt.Errorf("handoff clear: %w", err)
	}
	request := windowsStoreHandoff{Format: "tenetora-windows-store-handoff-v1", Root: r.Root, RootID: r.RootID, StateID: r.StateID, Operation: r.Operation, RecordSHA: recordSHA, ParentPID: owner.pid, ParentCreated: owner.created, WorkerID: r.WorkerID, WorkerSHA: r.WorkerSHA256}
	if owned && authority.Issue != nil {
		request.Format = "tenetora-windows-store-handoff-v3"
		request.Owner = authority.Reference
		request.Budget = &budgetTicket
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	handoff, err := windowsStoreCreate(ctx, t.state, "handoff.json", raw)
	if err != nil {
		return fmt.Errorf("handoff record write: %w", err)
	}
	t.track(handoff)
	if err := windowsStoreFinalSeal(ctx, handoff); err != nil {
		return fmt.Errorf("handoff record seal: %w", err)
	}
	if err = windowsSyncDirectory(t.state); err != nil {
		return fmt.Errorf("handoff state sync: %w", err)
	}
	if owned && authority.Issue != nil {
		proof, err := t.handoffPublication(ctx, request, handoff)
		if err != nil {
			return err
		}
		if err := authority.Issue(ctx, proof); err != nil {
			return fmt.Errorf("handoff original owner issuance: %w", err)
		}
		if err := t.verifyHandoffOwner(ctx, request, handoff, WindowsHandoffIssueCheck); err != nil {
			return fmt.Errorf("handoff original owner verification: %w", err)
		}
		if err := handoff.check(ctx); err != nil {
			return err
		}
	}
	parent, err := syscall.OpenProcess(0x00100000|0x1000, true, owner.pid)
	if err != nil {
		return fmt.Errorf("handoff parent open: %w", err)
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(parent)) }()
	actual, err := windowsStoreProcessIdentity(parent)
	if err != nil || actual != owner {
		return errors.Join(ErrChanged, err)
	}
	if err = syscall.SetHandleInformation(parent, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT); err != nil {
		return fmt.Errorf("handoff parent inherit: %w", err)
	}
	chain, err := s.holdWindowsStoreWorkerChain(ctx, r)
	if err != nil {
		return fmt.Errorf("handoff worker chain: %w", err)
	}
	defer func() { returned = errors.Join(returned, chain.close()) }()
	p, n, err := t.parent("releases/" + r.ReleaseID + "/bin/tenetora.exe")
	if err != nil {
		return err
	}
	worker, err := windowsStoreRead(ctx, p, n, 64*1024*1024)
	if err != nil {
		return fmt.Errorf("handoff worker read: %w", err)
	}
	t.track(worker)
	if worker.id.String() != r.WorkerID || contentDigest(worker.raw) != r.WorkerSHA256 {
		return ErrChanged
	}
	if hooks != nil && hooks.beforeWorkerSeal != nil {
		if err := hooks.beforeWorkerSeal(); err != nil {
			return err
		}
	}
	// A prior byte check or mapped image does not replace a live launch guard.
	// Establish it once and retain it in this session through StartProcess.
	// A sharing refusal leaves the original pending operation for explicit recovery.
	if err = windowsStoreFinalSeal(ctx, worker); err != nil {
		return fmt.Errorf("handoff worker seal: %w", err)
	}
	if err = chain.check(ctx); err != nil {
		return fmt.Errorf("handoff chain check: %w", err)
	}
	if err = worker.check(ctx); err != nil {
		return fmt.Errorf("handoff worker check: %w", err)
	}
	for k, slot := range r.Slots {
		if err = t.checkSlot(ctx, k, slot, false); err != nil {
			return fmt.Errorf("handoff slot %d check: %w", k, err)
		}
	}
	if err = t.check(ctx); err != nil {
		return fmt.Errorf("handoff session check: %w", err)
	}
	executable := filepath.Join(s.Path(), "releases", r.ReleaseID, "bin", "tenetora.exe")
	event, err := windowsStoreReadyEvent()
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(event)) }()
	var proceed syscall.Handle
	if owned {
		proceed, err = windowsStoreReadyEvent()
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, syscall.CloseHandle(proceed)) }()
	}
	packet := syscall.Handle(handoff.file.Fd())
	if err := syscall.SetHandleInformation(packet, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT); err != nil {
		return fmt.Errorf("handoff record inherit: %w", err)
	}
	argv := []string{executable, "__native-store-worker", s.Path(), operation, recordSHA, strconv.FormatUint(uint64(parent), 10) + ":" + strconv.FormatUint(uint64(event), 10) + ":" + strconv.FormatUint(uint64(packet), 10)}
	inheritedHandles := []syscall.Handle{parent, event, packet}
	if owned {
		argv[5] += ":" + strconv.FormatUint(uint64(proceed), 10)
		inheritedHandles = append(inheritedHandles, proceed)
	}
	if err = chain.check(ctx); err != nil {
		return fmt.Errorf("handoff chain pre-launch: %w", err)
	}
	if err = worker.check(ctx); err != nil {
		return fmt.Errorf("handoff worker pre-launch: %w", err)
	}
	// The parent must hold its NUL stdio handles for the whole StartProcess
	// call, because that is when the runtime duplicates them into the child.
	// Closing them earlier would either leak the parent's own pipes into the
	// worker or hand it invalid handles.
	if hooks != nil && hooks.beforeStart != nil {
		if err := hooks.beforeStart(); err != nil {
			return err
		}
	}
	if owned {
		if err := allocation.startAttempted(); err != nil {
			return err
		}
		startAttempted = true
	}
	child, err := startWindowsHandoffProcess(executable, argv, &os.ProcAttr{Dir: s.Path(), Env: os.Environ(), Sys: &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: inheritedHandles}})
	if child != nil {
		started = true
		defer func() { returned = errors.Join(returned, child.Release()) }()
	}
	if err != nil {
		return fmt.Errorf("handoff worker launch: %w", err)
	}
	started = true
	if owned {
		identity, err := windowsHandoffCreatedProcess(child)
		if err != nil {
			return err
		}
		proof, err := t.handoffPublication(ctx, request, handoff)
		if err != nil {
			return err
		}
		if err := authority.Claim(ctx, proof, identity); err != nil {
			return fmt.Errorf("handoff child grant: %w", err)
		}
		set, err := windowsProc("kernel32.dll", "SetEvent")
		if err != nil {
			return err
		}
		ok, _, cause := set.Call(uintptr(proceed))
		if ok == 0 {
			return windowsBOOLFailure(cause)
		}
	}
	status, waitErr := syscall.WaitForSingleObject(event, 30000)
	if waitErr != nil || status != syscall.WAIT_OBJECT_0 {
		return errors.Join(waitErr, errors.New("private worker did not acknowledge while parent was live; pending journal preserved"))
	}
	return errors.Join(chain.check(ctx), worker.check(ctx))
}

// CompleteWindowsReleaseStoreHandoff accepts only an exact pending operation
// and a genuine inherited handle to its recorded parent. It verifies its own
// executable by full native ID and bytes before waiting or mutating. Ordinary
// setup recovery remains separate and still requires explicit source identity.
type WindowsStoreActivationGate func(context.Context, string) (check func() error, close func() error, err error)

type windowsStoreHandoffCompletionHooks struct {
	beforeOwnerAuthorization func() error // Same-package real-process scheduling seam.
	afterPacketRelease       func() error // Same-package real mutation/cancellation seam.
}

func (s *Store) CompleteWindowsReleaseStoreHandoff(ctx context.Context, operation, recordSHA, parentText string, gates ...WindowsStoreActivationGate) (releaseID, manifestSHA string, out WindowsReleaseStoreOutcome, returned error) {
	return s.completeWindowsReleaseStoreHandoff(ctx, operation, recordSHA, parentText, nil, gates...)
}

func (s *Store) completeWindowsReleaseStoreHandoff(ctx context.Context, operation, recordSHA, parentText string, hooks *windowsStoreHandoffCompletionHooks, gates ...WindowsStoreActivationGate) (releaseID, manifestSHA string, out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "handoff-validate"
	defer func() {
		if returned != nil {
			out.RecoveryRequired = true
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	handles := strings.Split(parentText, ":")
	if len(handles) != 3 && len(handles) != 4 {
		return "", "", out, errors.New("invalid inherited parent handle pair")
	}
	number, err := strconv.ParseUint(handles[0], 10, 64)
	if err != nil || number == 0 || uint64(uintptr(number)) != number {
		return "", "", out, errors.New("invalid inherited parent process handle")
	}
	readyNumber, err := strconv.ParseUint(handles[1], 10, 64)
	if err != nil || readyNumber == 0 || uint64(uintptr(readyNumber)) != readyNumber || readyNumber == number {
		return "", "", out, errors.New("invalid inherited readiness event")
	}
	parent, ready := syscall.Handle(number), syscall.Handle(readyNumber)
	packetNumber, err := strconv.ParseUint(handles[2], 10, 64)
	if err != nil || packetNumber == 0 || uint64(uintptr(packetNumber)) != packetNumber || packetNumber == number || packetNumber == readyNumber {
		return "", "", out, errors.New("invalid inherited handoff record handle")
	}
	packet := syscall.Handle(packetNumber)
	var proceed syscall.Handle
	if len(handles) == 4 {
		value, e := strconv.ParseUint(handles[3], 10, 64)
		if e != nil || value == 0 || uint64(uintptr(value)) != value || value == number || value == readyNumber || value == packetNumber {
			return "", "", out, ErrChanged
		}
		proceed = syscall.Handle(value)
	}

	if operation == "" || !windowsStoreOperation.MatchString(operation) || !windowsStoreDigest.MatchString(recordSHA) {
		return "", "", out, ErrChanged
	}
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return "", "", out, err
	}
	defer func() {
		if err := t.close(); err != nil {
			out.Durable = false
			out.RecoveryRequired = true
			returned = errors.Join(returned, err)
		}
	}()
	r, journal, err := t.readRecord(ctx)
	if err != nil {
		return "", "", out, err
	}
	releaseID, manifestSHA = r.ReleaseID, r.ManifestSHA256
	out.TargetWrites, out.ReleasePublished = true, true
	out.Operation, out.RecordSHA = operation, recordSHA
	if r.Operation != operation || contentDigest(journal.raw) != recordSHA {
		return releaseID, manifestSHA, out, ErrChanged
	}
	handoff, err := windowsStoreRead(ctx, t.state, "handoff.json", windowsStoreHandoffMaxBytes)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	t.track(handoff)
	request, err := decodeWindowsStoreHandoff(handoff.raw)
	if err != nil || !windowsStoreHandoffMatches(request, r, recordSHA) {
		return releaseID, manifestSHA, out, errors.Join(ErrChanged, err)
	}
	if len(request.Owner) != 0 && (request.Budget == nil || proceed == 0) || len(request.Owner) == 0 && proceed != 0 {
		return releaseID, manifestSHA, out, ErrChanged
	}
	inherited, err := windowsRetainInheritedHandoff(ctx, packet, handoff)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	defer func() {
		if inherited != nil {
			returned = errors.Join(returned, inherited.Close())
		}
	}()
	actual, err := windowsStoreProcessIdentity(parent)
	if err != nil || actual.pid != request.ParentPID || actual.created != request.ParentCreated {
		return releaseID, manifestSHA, out, errors.Join(ErrChanged, err)
	}
	self, err := os.Executable()
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	expected := filepath.Join(s.Path(), "releases", r.ReleaseID, "bin", "tenetora.exe")
	canonical, err := filepath.EvalSymlinks(self)
	if err != nil || !strings.EqualFold(canonical, expected) {
		return releaseID, manifestSHA, out, errors.Join(errors.New("private worker is not the recorded immutable release executable"), err)
	}
	p, n, err := t.parent("releases/" + r.ReleaseID + "/bin/tenetora.exe")
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	worker, err := windowsStoreRead(ctx, p, n, 64*1024*1024)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	t.track(worker)
	if worker.id.String() != r.WorkerID || contentDigest(worker.raw) != r.WorkerSHA256 {
		return releaseID, manifestSHA, out, ErrChanged
	}
	module, err := windowsMainImage()
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	if err := windowsCheckMainImageFile(ctx, module, worker.file); err != nil {
		return releaseID, manifestSHA, out, err
	}
	// A parent can already have published/committed before an old mapped EXE
	// blocks retirement. Observe those original slot IDs before waiting so a
	// later timeout or validation failure cannot erase known effective facts.
	for _, index := range []int{3, 4} {
		slot := r.Slots[index]
		p, leaf, err := t.parent(slot.Path)
		if err != nil {
			return releaseID, manifestSHA, out, err
		}
		actual, err := windowsStoreRead(ctx, p, leaf, 64*1024*1024)
		if actual != nil {
			t.track(actual)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return releaseID, manifestSHA, out, err
		}
		if actual != nil && actual.version() == slot.After {
			if index == 3 {
				out.Published = true
			} else {
				out.Committed = true
			}
		}
		if err := t.checkSlot(ctx, index, slot, false); err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	out.SourceVerified = true
	// Refuse an already expired handle at entry. This private invocation must be
	// the one created by a live recorded owner, rather than a stale replay.
	status, err := syscall.WaitForSingleObject(parent, 0)
	if err != nil || status != syscall.WAIT_TIMEOUT {
		return releaseID, manifestSHA, out, errors.Join(errors.New("recorded parent was already expired at worker entry"), err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	if err = windowsValidatePrivateObject(ready, 6, user, 0x001f0003); err != nil {
		return releaseID, manifestSHA, out, err
	}
	if proceed != 0 {
		if err := windowsValidatePrivateObject(proceed, 6, user, 0x001f0003); err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	// Only authenticated inherited kernel objects become this runner's Close
	// responsibility. Arbitrary numeric private-command arguments cannot make
	// it close an unrelated handle in the current process.
	packetOwned := true
	defer func() {
		returned = errors.Join(returned, syscall.CloseHandle(parent), syscall.CloseHandle(ready))
		if proceed != 0 {
			returned = errors.Join(returned, syscall.CloseHandle(proceed))
		}
		if packetOwned {
			returned = errors.Join(returned, syscall.CloseHandle(packet))
		}
	}()
	packetVersion, err := windowsPublicationVersion(inherited)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	packetSecurity, err := windowsSecuritySnapshot(inherited)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	ctx = context.WithValue(ctx, windowsHandoffOriginalKey{}, windowsHandoffOriginal{root: r.RootID, state: r.StateID, operation: r.Operation, recordSHA: recordSHA, fileID: handoff.id.String(), sha: contentDigest(handoff.raw), version: packetVersion, security: packetSecurity})
	if hooks != nil && hooks.beforeOwnerAuthorization != nil {
		if err := hooks.beforeOwnerAuthorization(); err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	var allowance *windowsOccupationBudget
	authority, _ := ctx.Value(windowsHandoffAuthorityKey{}).(WindowsHandoffAuthority)
	if proceed != 0 {
		if authority.Settle == nil {
			return releaseID, manifestSHA, out, ErrChanged
		}
		if err := windowsWaitHandoffGrant(ctx, parent, proceed); err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	// The creator may still be appending this actual child's grant. Select
	// the original owner's complete stream only after its authenticated
	// go-ahead; a live partial append is not a failed original-object proof.
	// Issue and actual-child checks both precede budget adoption and ready.
	if err := t.verifyHandoffOwner(ctx, request, handoff, WindowsHandoffIssueCheck); err != nil {
		return releaseID, manifestSHA, out, err
	}
	if proceed != 0 {
		if err := t.verifyHandoffOwner(ctx, request, handoff, WindowsHandoffEnterCheck); err != nil {
			return releaseID, manifestSHA, out, err
		}
		if err := t.verifyTransaction(ctx, r, journal); err != nil {
			return releaseID, manifestSHA, out, err
		}
		ctx, allowance, err = windowsOccupationContinuation(ctx, *request.Budget)
		if err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	// This per-state native mutex also refuses a second worker owner while the
	// first waits. The parent never retains this gate across child startup.
	workerGate, err := fixedGate(ctx, t.state, true)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	defer func() {
		gateErr := workerGate()
		returned = errors.Join(returned, gateErr)
		if gateErr != nil {
			out.Durable = false
			out.RecoveryRequired = true
		}
	}()

	set, err := windowsProc("kernel32.dll", "SetEvent")
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	ok, _, setErr := set.Call(uintptr(ready))
	if ok == 0 {
		return releaseID, manifestSHA, out, windowsBOOLFailure(setErr)
	}
	out.Phase = "handoff-wait-parent"
	if allowance != nil {
		err = allowance.wait(ctx, func(interval time.Duration) (bool, error) {
			value, e := syscall.WaitForSingleObject(parent, uint32(interval/time.Millisecond))
			if e != nil {
				return false, e
			}
			if value != syscall.WAIT_OBJECT_0 && value != syscall.WAIT_TIMEOUT {
				return false, ErrChanged
			}
			return value == syscall.WAIT_OBJECT_0, nil
		})
		if err != nil {
			return releaseID, manifestSHA, out, err
		}
		proof, e := t.handoffPublication(ctx, request, handoff)
		if e != nil {
			return releaseID, manifestSHA, out, e
		}
		if e := authority.Settle(ctx, request.Owner, proof, int64(allowance.spent)); e != nil {
			return releaseID, manifestSHA, out, e
		}
	} else {
		deadline := time.NewTimer(5 * time.Minute)
		defer deadline.Stop()
		for {
			if err = ctx.Err(); err != nil {
				return releaseID, manifestSHA, out, err
			}
			status, err = syscall.WaitForSingleObject(parent, 100)
			if err != nil {
				return releaseID, manifestSHA, out, err
			}
			if status == syscall.WAIT_OBJECT_0 {
				break
			}
			if status != syscall.WAIT_TIMEOUT {
				return releaseID, manifestSHA, out, fmt.Errorf("unexpected native parent wait status %d", status)
			}
			select {
			case <-deadline.C:
				return releaseID, manifestSHA, out, errors.New("recorded parent did not exit before bounded handoff deadline")
			default:
			}
		}
	}
	if err = t.check(ctx); err != nil {
		return releaseID, manifestSHA, out, err
	}
	var check func() error
	if len(gates) > 1 {
		return releaseID, manifestSHA, out, ErrChanged
	}
	if len(gates) == 1 {
		var close func() error
		check, close, err = gates[0](ctx, manifestSHA)
		if err != nil {
			return releaseID, manifestSHA, out, err
		}
		if close != nil {
			defer func() { returned = errors.Join(returned, close()) }()
		}
	}
	lock, err := s.LockExisting(ctx, windowsStoreLock)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	defer func() {
		if err := lock(); err != nil {
			out.Durable = false
			out.RecoveryRequired = true
			returned = errors.Join(returned, err)
		}
	}()
	reread, record, err := t.readRecord(ctx)
	if err != nil {
		return releaseID, manifestSHA, out, err
	}
	if reread.Operation != operation || contentDigest(record.raw) != recordSHA {
		return releaseID, manifestSHA, out, ErrChanged
	}
	if check != nil {
		if err := check(); err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	// A new public invocation may have issued a later generation while this
	// child waited for its parent. Recheck current entry authority under the
	// post-parent activation gate; historical retirement authority is narrower.
	if err := t.verifyHandoffOwner(ctx, request, handoff, WindowsHandoffEnterCheck); err != nil {
		return releaseID, manifestSHA, out, err
	}
	// Retain the selected same-object named reader. Release only the inherited
	// deny-delete seals before retirement; clearHandoff must match the original
	// native ID and bytes above, including across this release boundary.
	closePacketErr := errors.Join(inherited.Close(), syscall.CloseHandle(packet))
	inherited, packetOwned = nil, false
	if closePacketErr != nil {
		return releaseID, manifestSHA, out, closePacketErr
	}
	if hooks != nil && hooks.afterPacketRelease != nil {
		if err := hooks.afterPacketRelease(); err != nil {
			return releaseID, manifestSHA, out, err
		}
	}
	var activationHooks *windowsStoreHooks
	if check != nil {
		activationHooks = &windowsStoreHooks{transition: func(string) error { return check() }}
	}
	observed := out
	out, err = t.activate(ctx, r, record, activationHooks)
	out.SourceVerified = out.SourceVerified || observed.SourceVerified
	out.TargetWrites = out.TargetWrites || observed.TargetWrites
	out.ReleasePublished = out.ReleasePublished || observed.ReleasePublished
	out.Published = out.Published || observed.Published
	out.Committed = out.Committed || observed.Committed
	runtime.KeepAlive(worker)
	return releaseID, manifestSHA, out, err
}

// WindowsStorePendingIdentity is read-only and grants no mutation authority.
func (s *Store) WindowsStorePendingIdentity(ctx context.Context) (releaseID, manifestSHA string, present bool, returned error) {
	t, err := s.windowsStoreSession(ctx, false)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	r, _, err := t.readRecord(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return r.ReleaseID, r.ManifestSHA256, true, nil
}

// WindowsStorePendingOrigin observes the exact prior current or receipt from
// one pending activation. The native operation still owns all recovery.
func (s *Store) WindowsStorePendingOrigin(ctx context.Context) (path string, raw []byte, manifest string, returned error) {
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return "", nil, "", err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	r, record, err := t.readRecord(ctx)
	if err != nil {
		return "", nil, "", err
	}
	t.track(record)
	index := 1
	if !r.Slots[index].Before.Present {
		index = 3
	}
	slot := r.Slots[index]
	parent, leaf, err := t.parent(slot.Path)
	if err != nil {
		return "", nil, "", err
	}
	if err := t.checkSlot(ctx, index, slot, false); err != nil {
		return "", nil, "", err
	}
	if input, err := windowsStoreExpected(ctx, parent, leaf, slot.Before); err == nil {
		t.track(input)
		return slot.Path, append([]byte{}, input.raw...), r.ManifestSHA256, t.check(ctx)
	}
	input, err := windowsStoreExpected(ctx, t.state, windowsStoreAux(index, true), slot.Before)
	if err != nil {
		return "", nil, "", err
	}
	t.track(input)
	return slot.Path, append([]byte{}, input.raw...), r.ManifestSHA256, t.check(ctx)
}

func windowsStoreReadyEvent() (syscall.Handle, error) {
	user, err := windowsCurrentUserSID()
	if err != nil {
		return 0, err
	}
	sid, err := user.String()
	if err != nil {
		return 0, err
	}
	descriptor, err := windowsDescriptor("O:" + sid + "D:P(A;;0x001f0003;;;" + sid + ")")
	if err != nil {
		return 0, err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	attributes := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: uintptr(descriptor), InheritHandle: 1}
	create, err := windowsProc("kernel32.dll", "CreateEventExW")
	if err != nil {
		return 0, err
	}
	handle, _, callErr := create.Call(uintptr(unsafe.Pointer(&attributes)), 0, 1, 0x00120002)
	runtime.KeepAlive(attributes)
	runtime.KeepAlive(descriptor)
	if handle == 0 {
		return 0, windowsBOOLFailure(callErr)
	}
	h := syscall.Handle(handle)
	if err = windowsValidatePrivateObject(h, 6, user, 0x001f0003); err != nil {
		return 0, errors.Join(err, syscall.CloseHandle(h))
	}
	return h, nil
}

func windowsStoreHandoffMatches(h windowsStoreHandoff, r windowsStoreRecord, sha string) bool {
	return h.Root == r.Root && h.RootID == r.RootID && h.StateID == r.StateID && h.Operation == r.Operation && h.RecordSHA == sha && h.WorkerID == r.WorkerID && h.WorkerSHA == r.WorkerSHA256
}
func windowsStoreProcessAlive(expected windowsStoreProcess) (alive bool, returned error) {
	h, err := syscall.OpenProcess(0x00100000|0x1000, false, expected.pid)
	if errors.Is(err, syscall.Errno(87)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, syscall.CloseHandle(h)) }()
	actual, err := windowsStoreProcessIdentity(h)
	if err != nil {
		return false, err
	}
	if actual != expected {
		return false, nil
	}
	status, err := syscall.WaitForSingleObject(h, 0)
	if err != nil {
		return false, err
	}
	if status == syscall.WAIT_TIMEOUT {
		return true, nil
	}
	if status == syscall.WAIT_OBJECT_0 {
		return false, nil
	}
	return false, ErrChanged
}
func (t *windowsStoreSession) clearHandoff(ctx context.Context, r windowsStoreRecord, sha string, remove bool) error {
	f, err := windowsStoreRead(ctx, t.state, "handoff.json", windowsStoreHandoffMaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if _, retained := ctx.Value(windowsHandoffOriginalKey{}).(windowsHandoffOriginal); retained {
			return ErrChanged
		}
		return nil
	}
	if err != nil {
		return err
	}
	t.track(f)
	if err := windowsCheckHandoffOriginal(ctx, r, sha, f); err != nil {
		return err
	}
	h, err := decodeWindowsStoreHandoff(f.raw)
	if err != nil || !windowsStoreHandoffMatches(h, r, sha) {
		return errors.Join(ErrChanged, err)
	}
	if err := t.verifyHandoffOwner(ctx, h, f, WindowsHandoffRetireCheck); err != nil {
		return err
	}
	alive, err := windowsStoreProcessAlive(windowsStoreProcess{h.ParentPID, h.ParentCreated})
	if err != nil {
		return err
	}
	if alive {
		return errors.New("live parent owns the pending handoff; preserve it until that parent exits")
	}
	if remove {
		return windowsStoreRemove(ctx, f)
	}
	return nil
}

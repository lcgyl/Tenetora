package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

type publicationReadKey struct{}

// Same-package scheduling observations; production contexts have none.
type publicationReadHooksKey struct{}
type publicationReadHooks struct{ beforeAdmission func() }

// A successful completion preserves the original error value and its legacy
// classification. Only actual additional failures require a joined error.
func mergeCompletion(primary error, completion ...error) error {
	for _, err := range completion {
		if err == nil {
			continue
		}
		if primary == nil {
			primary = err
		} else {
			primary = errors.Join(primary, err)
		}
	}
	return primary
}

// This authority exists only while this exact native exclusive gate is held.
// No public value, serialized receipt or caller pathname can construct it.
type heldFixedReadGate struct {
	parentID  string
	target    string
	targetIDs map[string]bool
	active    atomic.Bool
}

type publicationReadLease struct {
	mu      sync.Mutex
	active  bool
	issued  context.Context
	gate    *heldFixedReadGate
	readers int
	drained chan struct{}
}

// beginRead makes admission and revocation one short critical section. Native
// gate waits and reads hold a reference, never the admission mutex itself.
func (lease *publicationReadLease) beginRead(ctx context.Context) (func(), error) {
	lease.mu.Lock()
	if err := lease.valid(ctx); err != nil {
		lease.mu.Unlock()
		return nil, err
	}
	lease.readers++
	lease.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			lease.mu.Lock()
			lease.readers--
			if !lease.active && lease.readers == 0 && lease.drained != nil {
				close(lease.drained)
			}
			lease.mu.Unlock()
		})
	}, nil
}

func (lease *publicationReadLease) revoke() {
	lease.mu.Lock()
	lease.active = false
	if lease.drained == nil {
		lease.drained = make(chan struct{})
		if lease.readers == 0 {
			close(lease.drained)
		}
	}
	drained := lease.drained
	lease.mu.Unlock()
	<-drained
}

// WithoutCancel may remove the caller's Done channel, never the issued lease
// lifetime. Keep both cancellation sources in every context-aware byte/metadata
// read, including reads still waiting on another parent's native gate.
func publicationReadContext(ctx context.Context) (context.Context, func()) {
	lease, ok := ctx.Value(publicationReadKey{}).(*publicationReadLease)
	if !ok {
		return ctx, func() {}
	}
	derived, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lease.issued, cancel)
	if lease.issued.Err() != nil {
		cancel()
	}
	return derived, func() { stop(); cancel() }
}

func publicationReadContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease, ok := ctx.Value(publicationReadKey{}).(*publicationReadLease); ok {
		return lease.issued.Err() // Synchronous even before an AfterFunc is scheduled.
	}
	return nil
}

func mutationContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, ok := ctx.Value(publicationReadKey{}).(*publicationReadLease); ok {
		return errors.New("publication checker context is read-only")
	}
	if ctx.Value(fixedObservationKey{}) != nil {
		return errors.New("fixed publication observation context is read-only")
	}
	return nil
}

func mutationSupported(ctx context.Context) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	return writesSupported()
}

func (lease *publicationReadLease) valid(ctx context.Context) error {
	if err := lease.checkIssued(ctx); err != nil {
		return err
	}
	if !lease.active {
		return errors.New("publication read lease is revoked")
	}
	return nil
}

func (lease *publicationReadLease) checkIssued(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := lease.issued.Err(); err != nil {
		return err
	}
	if lease.gate != nil && !lease.gate.active.Load() {
		return errors.New("publication read lease is revoked")
	}
	return nil
}

func publicationReadTarget(ctx context.Context, parent *os.Root, name string) error {
	return publicationReadIdentity(ctx, parent, name, "")
}

func publicationReadIdentity(ctx context.Context, parent *os.Root, name, knownID string) error {
	lease, ok := ctx.Value(publicationReadKey{}).(*publicationReadLease)
	if !ok {
		return nil
	}
	// Target IDs and gate identity are immutable after issue. This guard may
	// run inside an already borrowed read; never recursively RLock behind a
	// revoker waiting for that read. Issued cancellation is the lifetime fence.
	if err := lease.checkIssued(ctx); err != nil {
		return err
	}
	if lease.gate == nil {
		return nil
	}
	id, err := removalDirectoryID(parent)
	if err != nil {
		return err
	}
	sameName := name == lease.gate.target || runtime.GOOS == "windows" && strings.EqualFold(name, lease.gate.target)
	if id == lease.gate.parentID && sameName {
		return errors.New("publication checker cannot read its mutating target; use the original typed target fence")
	}
	if id != lease.gate.parentID {
		return nil
	}
	if knownID == "" {
		knownID, err = publicationLeafIdentity(parent, name)
		if err != nil {
			return err
		}
	}
	if knownID != "" && lease.gate.targetIDs[knownID] {
		return errors.New("publication checker cannot read its mutating target through a native alias")
	}
	return lease.checkIssued(ctx)
}

func publicationLeafIdentity(parent *os.Root, name string) (string, error) {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
		return "", ErrChanged
	}
	file, err := openMetadataObject(parent, name, info.IsDir(), MetadataObserve)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", err
	}
	id, err := publicationHandleID(file)
	if err != nil {
		return "", err
	}
	if err := inputInitialIdentity(info, id); err != nil {
		return "", err
	}
	// Stay metadata-only. The older publicationFileIDAt Unix implementation
	// reopens O_RDONLY, which is not part of MetadataObserve's access policy.
	if err := checkMetadataName(parent, name, &retainedObject{file: file, info: opened, id: id}, MetadataObserve); err != nil {
		return "", err
	}
	return id, nil
}

func borrowPublicationRead(ctx context.Context, directory *os.Root) (func() error, bool, error) {
	lease, ok := ctx.Value(publicationReadKey{}).(*publicationReadLease)
	if !ok {
		return nil, false, nil
	}
	if err := lease.checkIssued(ctx); err != nil {
		return nil, false, err
	}
	if hooks, _ := ctx.Value(publicationReadHooksKey{}).(*publicationReadHooks); hooks != nil && hooks.beforeAdmission != nil {
		hooks.beforeAdmission()
	}
	releaseRead, err := lease.beginRead(ctx)
	if err != nil {
		return nil, false, err
	}
	borrowed := false
	if lease.gate != nil {
		id, err := removalDirectoryID(directory)
		if err != nil {
			releaseRead()
			return nil, false, err
		}
		borrowed = id == lease.gate.parentID
	}
	var nativeRelease func() error
	var closeContext func()
	if !borrowed {
		// A nonmatching/nil gate remains a real native read acquisition. Keep
		// its entire wait/read within this issued lease, not merely its entry.
		readCtx, closeRead := publicationReadContext(ctx)
		var err error
		nativeRelease, err = nativeFixedGate(readCtx, directory, false)
		if err == nil {
			err = lease.checkIssued(readCtx)
		}
		if err != nil {
			if nativeRelease != nil {
				err = mergeCompletion(err, nativeRelease())
			}
			closeRead()
			releaseRead()
			return nil, false, err
		}
		closeContext = closeRead
	}
	var once sync.Once
	var completed error
	return func() error {
		once.Do(func() {
			if nativeRelease != nil {
				completed = nativeRelease()
				closeContext()
			}
			releaseRead()
		})
		return completed
	}, true, nil
}

// The completion category survives joins without turning an acquisition error
// into a release error. Callers retain all earlier namespace/commit facts.
type fixedGateReleaseError struct{ cause error }

func (e *fixedGateReleaseError) Error() string { return "directory gate release: " + e.cause.Error() }
func (e *fixedGateReleaseError) Unwrap() error { return e.cause }

// HasGateCompletionFailure distinguishes an absent input from a joined error
// whose owned directory gate also failed to finish.
func HasGateCompletionFailure(err error) bool {
	var failed *fixedGateReleaseError
	return errors.As(err, &failed)
}

func gateCompletionError(err error) error {
	if err == nil {
		return nil
	}
	var existing *fixedGateReleaseError
	if errors.As(err, &existing) {
		return err
	}
	return &fixedGateReleaseError{cause: err}
}

func projectFixedGateOutcome(out FixedOutcome, returned error) (FixedOutcome, error) {
	var failed *fixedGateReleaseError
	if !errors.As(returned, &failed) {
		return out, returned
	}
	out.Durable = false
	return out, &FixedError{Outcome: out, Cause: returned}
}

func fixedGate(ctx context.Context, directory *os.Root, exclusive bool) (func() error, error) {
	if exclusive {
		if err := mutationContext(ctx); err != nil {
			return nil, err
		}
	} else {
		if release, borrowed, err := borrowPublicationRead(ctx, directory); borrowed || err != nil {
			return release, err
		}
	}
	return nativeFixedGate(ctx, directory, exclusive)
}

func checkedFixedGate(ctx context.Context, parent *os.Root, name string, targetIDs ...string) (func() error, *heldFixedReadGate, error) {
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return nil, nil, err
	}
	id, err := removalDirectoryID(parent)
	if err != nil {
		return nil, nil, mergeCompletion(err, release())
	}
	ids := make(map[string]bool, len(targetIDs)+1)
	for _, value := range targetIDs {
		if value != "" {
			ids[value] = true
		}
	}
	current, err := publicationLeafIdentity(parent, name)
	if err != nil {
		return nil, nil, mergeCompletion(err, release())
	}
	if current != "" {
		ids[current] = true
	}
	gate := &heldFixedReadGate{parentID: id, target: name, targetIDs: ids}
	gate.active.Store(true)
	return func() error { gate.active.Store(false); return release() }, gate, nil
}

func runPublicationCheck(ctx context.Context, gate *heldFixedReadGate, check func(context.Context) error) error {
	issued, cancel := context.WithCancel(ctx)
	lease := &publicationReadLease{active: true, issued: issued, gate: gate}
	defer func() {
		cancel()
		// Stop new admissions before waiting for previously borrowed reads.
		// Each read can leave without competing with a pending write lock.
		lease.revoke()
	}()
	if err := issued.Err(); err != nil {
		return err
	}
	if err := check(context.WithValue(issued, publicationReadKey{}, lease)); err != nil {
		return err
	}
	return issued.Err()
}

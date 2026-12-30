package safeio

import (
	"context"
	"errors"
	"os"
	"sync"
)

// NativeLock is an in-process capability retaining an actual native lock and
// the original selected lock entry. JSON, a path, PID, or fact string cannot
// construct one. Copies share one lifetime and Close reports late failures.
type NativeLock struct{ state *nativeLockState }

// NativeLockFacts are readonly observations of the actual retained lock.
// They cannot construct or transfer exclusion authority.
type NativeLockFacts struct{ NativeID string }

type nativeLockState struct {
	mu          sync.Mutex
	store       *Store
	path        string
	metadata    *MetadataVersion
	lineage     *MetadataVersion
	lineagePath string
	release     func() error
	file        *os.File // Borrowed from release, always the lock-owning handle.
	closed      bool
	closeErr    error
}

func (*NativeLock) String() string   { return "native lock (sealed)" }
func (*NativeLock) GoString() string { return "native lock (sealed)" }

func (s *Store) LockNative(ctx context.Context, path string) (*NativeLock, error) {
	return s.selectNativeLock(ctx, path, true)
}

func (s *Store) LockExistingNative(ctx context.Context, path string) (*NativeLock, error) {
	return s.selectNativeLock(ctx, path, false)
}

func (s *Store) selectNativeLock(ctx context.Context, path string, create bool) (*NativeLock, error) {
	state := &nativeLockState{store: s, path: path}
	// The callback runs after the real lock file opens and before any wait.
	// lockMode rechecks that same native inode after acquiring it. Therefore a
	// successful return plus the selected metadata check binds both originals;
	// selecting metadata only after Lock returned would leave a rename gap.
	release, err := s.lockModeFile(ctx, path, func() error {
		var err error
		state.metadata, err = s.SelectMetadata(ctx, path, MetadataPrivateOwned)
		return err
	}, create, func(file *os.File) error {
		state.file = file
		return nil
	})
	if err != nil {
		if state.metadata != nil {
			err = errors.Join(err, state.metadata.Close())
		}
		return nil, err
	}
	state.release = release
	if err := state.metadata.Check(ctx, s, path); err != nil {
		return nil, errors.Join(err, state.closeLocked())
	}
	return &NativeLock{state: state}, nil
}

func (s *nativeLockState) checkLocked(ctx context.Context) error {
	if s == nil || s.closed || s.release == nil || s.metadata == nil {
		return ErrChanged
	}
	if err := s.metadata.Check(ctx, s.store, s.path); err != nil {
		return err
	}
	if s.lineage != nil {
		return s.lineage.Check(ctx, s.store, s.lineagePath)
	}
	return nil
}

func (l *NativeLock) Check(ctx context.Context) error {
	if l == nil || l.state == nil {
		return ErrChanged
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocked(ctx)
}

// SelectInput reads only after acquisition, using the actual holding handle.
// Its original metadata was retained before any lock wait; it must still match
// before and after bytes are read. The returned input owns a separate handle,
// while CheckInput reads through the holder for as long as its lock is live.
func (l *NativeLock) SelectInput(ctx context.Context, limit int64) ([]byte, *InputVersion, error) {
	if l == nil || l.state == nil {
		return nil, nil, ErrChanged
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return nil, nil, err
	}
	if s.file == nil {
		return nil, nil, ErrChanged
	}
	return s.store.selectInputFromMetadataFile(ctx, s.path, limit, s.metadata, nil, nil, nil, s.file)
}

// CheckInput binds the original byte selection to the retained lock object.
// Windows byte-range locks belong to the acquiring handle: reading the other
// InputVersion handle would conflict with our own lock. Use the actual holder
// for the same identity, bytes, private profile and namespace checks instead.
// Neither a matching path nor matching bytes can substitute another object.
func (l *NativeLock) CheckInput(ctx context.Context, version *InputVersion) error {
	if l == nil || l.state == nil {
		return ErrChanged
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return err
	}
	if s.file == nil {
		return ErrChanged
	}
	if err := version.checkWithFile(ctx, s.store, s.path, s.file); err != nil {
		return err
	}
	return s.checkLocked(ctx)
}

func (l *NativeLock) Facts() (NativeLockFacts, error) {
	if l == nil || l.state == nil {
		return NativeLockFacts{}, ErrChanged
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.metadata == nil || s.release == nil {
		return NativeLockFacts{}, ErrChanged
	}
	facts, err := s.metadata.Facts()
	if err != nil {
		return NativeLockFacts{}, err
	}
	return NativeLockFacts{NativeID: facts.NativeID}, nil
}

func (s *nativeLockState) closeLocked() error {
	return s.closeLockedMode(true)
}

func (s *nativeLockState) closeLockedMode(checkTarget bool) error {
	if s.closed {
		return s.closeErr
	}
	if checkTarget {
		s.closeErr = s.checkLocked(context.Background())
	}
	s.closed = true
	if s.release != nil {
		s.closeErr = errors.Join(s.closeErr, s.release())
	}
	if s.metadata != nil {
		s.closeErr = errors.Join(s.closeErr, s.metadata.Close())
	}
	if s.lineage != nil {
		s.closeErr = errors.Join(s.closeErr, s.lineage.Close())
	}
	return s.closeErr
}

func (l *NativeLock) Close() error {
	return l.closeMode(true)
}

// CloseForRemoval releases a lock after its authorized target was removed.
// The native handle and lineage are still closed, while the ordinary target
// identity check is skipped because removal is the operation contract.
func (l *NativeLock) CloseForRemoval() error {
	return l.closeMode(false)
}

func (l *NativeLock) closeMode(checkTarget bool) error {
	if l == nil || l.state == nil {
		return nil
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLockedMode(checkTarget)
}

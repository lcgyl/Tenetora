//go:build windows

package safeio

import (
	"context"
	"errors"
	"reflect"
)

// SelectWindowsFile observes the original locking handle. Reading a second
// handle would conflict with its own byte range lock on Windows.
func (l *NativeLock) SelectWindowsFile(ctx context.Context) (p WindowsRetirementFile, returned error) {
	if l == nil || l.state == nil {
		return p, ErrChanged
	}
	s := l.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return p, err
	}
	if s.file == nil {
		return p, ErrChanged
	}
	p.Path = s.path
	var err error
	p.Parents, err = s.store.windowsRetirementParents(ctx, s.path)
	if err != nil {
		return p, err
	}
	p, err = windowsRetirementFileState(s.file, p)
	if err != nil {
		return p, err
	}
	p.OriginalChange, p.OriginalLinks = p.Change, p.Links
	return p, s.checkLocked(ctx)
}

func (l *NativeLock) CheckWindowsFile(ctx context.Context, original WindowsRetirementFile) error {
	actual, err := l.SelectWindowsFile(ctx)
	if err != nil || !reflect.DeepEqual(actual, original) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

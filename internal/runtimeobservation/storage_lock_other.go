//go:build !windows

package runtimeobservation

import (
	"context"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selection) checkLock(ctx context.Context) error {
	if s.lockVersion != nil {
		return s.lockVersion.Check(ctx, s.store, s.target(s.lockPath))
	}
	return nil
}

func finishRecordLock(_ *Result, _ *error, release func() error) {
	release()
}

func (s *selection) lockSelected(ctx context.Context, path string) (func() error, error) {
	_, version, err := s.store.SelectInput(ctx, path, MaxBytes, safeio.InputPrivateState)
	if err != nil {
		return nil, err
	}
	s.lockVersion = version
	release, err := s.store.LockExisting(ctx, path)
	if err != nil {
		version.Close()
		s.lockVersion = nil
		return nil, err
	}
	if err = s.check(ctx); err != nil {
		release()
		version.Close()
		s.lockVersion = nil
		return nil, err
	}
	return release, nil
}

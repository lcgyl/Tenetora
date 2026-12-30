//go:build windows

package runtimeobservation

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func (s *selection) checkLock(ctx context.Context) error {
	if s.lockVersion == nil {
		return nil
	}
	if s.nativeLock == nil {
		return safeio.ErrChanged
	}
	return s.nativeLock.CheckInput(ctx, s.lockVersion)
}

func finishRecordLock(result *Result, returned *error, release func() error) {
	if err := release(); err != nil {
		if *returned == nil {
			result.Status = "lock-release-unconfirmed"
			if result.OperationCommitted {
				result.Status = "committed-lock-release-unconfirmed"
			}
		}
		*returned = errors.Join(*returned, err)
	}
}

func (s *selection) lockSelected(ctx context.Context, path string) (func() error, error) {
	held, err := s.store.LockExistingNative(ctx, path)
	if err != nil {
		return nil, err
	}
	_, version, err := held.SelectInput(ctx, MaxBytes)
	if err != nil {
		return nil, errors.Join(err, held.Close())
	}
	s.lockVersion, s.nativeLock = version, held
	if err := s.check(ctx); err != nil {
		s.nativeLock = nil
		s.lockVersion = nil
		return nil, errors.Join(err, version.Close(), held.Close())
	}
	return held.Close, nil
}

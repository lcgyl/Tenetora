package safeio

import (
	"context"
	"errors"
	"io/fs"
)

// ObserveExistingLock samples occupancy without creating or modifying a
// record. It never returns an acquired lock and cannot authorize any write.
func (s *Store) ObserveExistingLock(ctx context.Context, path string) (busy bool, returned error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	parent, name, err := s.readParent(path)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	file, err := openLockFileMode(parent, name, parent.OpenFile, false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	selected, err := file.Stat()
	if err != nil {
		return false, err
	}
	locked, err := tryLock(file)
	if err != nil {
		return false, err
	}
	if err := s.validateAcquiredLock(parent, path, selected); err != nil {
		return false, err
	}
	return !locked, ctx.Err()
}

package safeio

import (
	"errors"
	"os"
)

// OpenReadFile opens one bounded regular file read-only through the pinned
// root, rejecting redirected components and inode replacement during open.
// The caller owns the returned descriptor and must close it.
func (s *Store) OpenReadFile(path string, maxBytes int64) (gateReturned0 *os.File, gateReturnedError error) {
	if maxBytes <= 0 || maxBytes > 1024*1024*1024 {
		return nil, errors.New("invalid read-only stream size limit")
	}
	directory, name, err := s.parent(path, false)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	releaseGate, gateErr := fixedReadGate(directory, name)
	if gateErr != nil {
		return nil, gateErr
	}
	defer func() {
		gateErr := releaseGate()
		gateReturnedError = mergeCompletion(gateReturnedError, gateErr)
		if gateErr != nil && gateReturned0 != nil {
			gateReturnedError = mergeCompletion(gateReturnedError, gateReturned0.Close())
			gateReturned0 = nil
		}
	}()

	before, err := directory.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || redirected(before) || before.Size() > maxBytes {
		return nil, errors.New("selected stream is unsafe or exceeds size limit")
	}
	file, err := directory.OpenFile(name, os.O_RDONLY|nonblockingFlag(), 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() > maxBytes {
		file.Close()
		return nil, errors.New("selected stream changed while opening")
	}
	return file, nil
}

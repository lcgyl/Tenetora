package safeio

import (
	"errors"
	"os"
)

func (s *Store) openInputDirectory(parent *os.Root, name string) (*os.Root, error) {
	if s.inputSharing {
		return openSharedInputDirectory(parent, name)
	}
	return openInputDirectory(parent, name)
}

func selectedInputFileIDAt(parent *os.Root, name string, expected *os.File, shared bool) (string, error) {
	if shared {
		return inputSharedFileIDAt(parent, name, expected)
	}
	return publicationFileIDAt(parent, name, expected)
}

// checkInputDirectory rechecks a read-only named directory against the retained
// original. Only the caller-selected input-sharing policy differs from the
// ordinary creation/writer checker; no new expected identity is selected.
func (s *Store) checkInputDirectory(parent *os.Root, name string, original *os.Root) error {
	expected, err := removalDirectoryID(original)
	if err != nil {
		return err
	}
	named, err := s.openInputDirectory(parent, name)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer named.Close()
	actual, err := removalDirectoryID(named)
	if err != nil || actual != expected {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

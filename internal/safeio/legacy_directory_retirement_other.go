//go:build !windows

package safeio

import (
	"context"
	"errors"
	"os"
)

var errLegacyRetirementWindowsOnly = errors.New("legacy directory access-profile retirement requires Windows")

func (s *Store) CaptureLegacyRetirementSource(context.Context, *os.Root) (LegacyRetirementSource, error) {
	return LegacyRetirementSource{}, errLegacyRetirementWindowsOnly
}

func (s *Store) RetireLegacyDirectory(context.Context, *os.Root, LegacyRetirementSource, PublicationProof) error {
	return errLegacyRetirementWindowsOnly
}

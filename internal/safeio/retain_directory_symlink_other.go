//go:build !darwin && !linux

package safeio

import "context"

func (s *Store) RetainDirectorySymlink(context.Context, *Store, SymlinkProof, string, string, func(SymlinkProof) error) (SymlinkProof, error) {
	return SymlinkProof{}, ErrSymlinkUnsupported
}

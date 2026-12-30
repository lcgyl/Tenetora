//go:build !windows

package safeio

import "context"

func (s *Store) removePublishedPlatform(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof) error, guard func() error) error {
	return s.removeWithProof(ctx, publication.Path, publication.SHA, limit, nil, nil, authorize, guard, nil, publication)
}

func (s *Store) removePublishedAnchored(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof, PublicationProof) error, guard func() error) error {
	return s.removeWithProof(ctx, publication.Path, publication.SHA, limit, nil, nil, nil, guard, authorize, publication)
}

func (s *Store) recoverRemovalPlatform(ctx context.Context, proof RemovalProof, guards ...func() error) error {
	if nativeRemovalFields(proof) {
		return ErrChanged
	}
	return s.recoverRemovalPOSIX(ctx, proof, guards...)
}

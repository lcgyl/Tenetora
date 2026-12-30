package installunit

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func verifyExecutingDigest(ctx context.Context, want string) error {
	if err := safeio.CheckWindowsExecutingImageDigest(ctx, want); err != nil {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

func verifyReservedExecutingDigest(ctx context.Context, beforeSHA, desiredSHA string) error {
	if err := safeio.CheckWindowsExecutingImageDigest(ctx, beforeSHA, desiredSHA); err != nil {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

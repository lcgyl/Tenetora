//go:build !windows

package installunit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// Keep the existing non-Windows execution check unchanged.
func verifyExecutingDigest(ctx context.Context, want string) error {
	name, err := os.Executable()
	if err != nil {
		return err
	}
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > 128*1024*1024 {
		return errors.Join(ErrConflict, err)
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, 128*1024*1024+1))
	if err != nil || count != before.Size() || hex.EncodeToString(hash.Sum(nil)) != want {
		return errors.Join(ErrConflict, err)
	}
	after, err := os.Stat(name)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return errors.Join(ErrConflict, err)
	}
	return ctx.Err()
}

func verifyReservedExecutingDigest(ctx context.Context, beforeSHA, desiredSHA string) error {
	if err := verifyExecutingDigest(ctx, beforeSHA); err != nil {
		return verifyExecutingDigest(ctx, desiredSHA)
	}
	return nil
}

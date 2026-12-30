package investment

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// A review is caller-authored ordinary data. Keep its first external parent
// and file selection alive; no owner-only policy or later pathname adoption.
type selectedReview struct {
	store   *safeio.Store
	root    *safeio.MetadataVersion
	version *safeio.InputVersion
	name    string
	raw     []byte
}

func selectReview(ctx context.Context, path string) (*selectedReview, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	parent, err := governance.OpenProjectRoot(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	s := &selectedReview{store: parent, name: filepath.Base(abs)}
	fail := func(err error) (*selectedReview, error) { s.close(); return nil, err }
	s.root, err = parent.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return fail(err)
	}
	s.raw, s.version, err = parent.SelectInput(ctx, s.name, 1024*1024, safeio.InputAuthored)
	if err != nil {
		return fail(err)
	}
	if err := s.check(ctx); err != nil {
		return fail(err)
	}
	return s, nil
}

func (s *selectedReview) check(ctx context.Context) error {
	if err := s.root.CheckDirectory(ctx, s.store, "."); err != nil {
		return err
	}
	raw, err := s.store.ReadInput(ctx, s.name, 1024*1024, s.version)
	if err != nil || !bytes.Equal(raw, s.raw) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return ctx.Err()
}

func (s *selectedReview) close() {
	if s.version != nil {
		s.version.Close()
	}
	if s.root != nil {
		s.root.Close()
	}
	if s.store != nil {
		s.store.Close()
	}
}

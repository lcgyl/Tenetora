package installunit

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Private ZCode bookkeeping is selected by the real platform ownership/DACL
// purpose and full native ID. A Windows displayed mode is never authority.
func (s *selected) zcodeSelectPrivateInput(ctx context.Context, store *safeio.Store, name string, limit int64) ([]byte, *safeio.InputVersion, error) {
	meta, err := store.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, nil, err
	}
	defer meta.Close()
	facts, err := meta.Facts()
	if err != nil || !privateFactsMatch(facts, "file", 0600) {
		return nil, nil, errors.Join(ErrConflict, err)
	}
	raw, input, err := store.SelectInputFromMetadata(ctx, name, limit, meta)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) ([]byte, *safeio.InputVersion, error) { input.Close(); return nil, nil, err }
	selected, err := input.Facts()
	if err != nil || selected.NativeID != facts.NativeID || selected.SHA256 != digest(raw) {
		return fail(errors.Join(ErrConflict, err))
	}
	if err := input.Check(ctx, store, name); err != nil {
		return fail(err)
	}
	if err := meta.Check(ctx, store, name); err != nil {
		return fail(err)
	}
	return raw, input, nil
}

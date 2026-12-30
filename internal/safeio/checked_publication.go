package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

// PublishModeCheckedContext performs a non-authorizing, bounded input check at
// the publication fences. Unlike an authorizer, check receives no receipt and
// mints no publication anchor. Use its derived context for read-only APIs; it is
// revoked on return and cannot read this mutation's own target public name.
func (s *Store) PublishModeCheckedContext(ctx context.Context, path string, content []byte, mode fs.FileMode, check func(context.Context) error) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if check == nil {
		return errors.New("pure publication requires a bounded checker")
	}
	return s.writeModeFencedInputContext(ctx, path, content, nil, true, func(_ *os.Root, _ string) error { return ctx.Err() }, mode, nil, true, nil, false, nil, check)
}

// ReplaceInputChecked keeps the original selected input and a separate bounded
// check throughout replacement, without minting a publication anchor.
func (s *Store) ReplaceInputChecked(ctx context.Context, path, expectedSHA string, expectedMode fs.FileMode, version *InputVersion, content []byte, newMode fs.FileMode, limit int64, check func(context.Context) error) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if check == nil {
		return errors.New("pure typed replacement requires a bounded checker")
	}
	return s.replaceInputFenced(ctx, path, expectedSHA, expectedMode, version, content, newMode, limit, check)
}

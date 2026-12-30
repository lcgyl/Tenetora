package source

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// LifecycleTracked binds exact index membership without expanding pathspecs or
// executing discovered project commands. A missing Git repository is explicit.
func LifecycleTracked(ctx context.Context, root, selected string) (bool, error) {
	if !CanonicalGitPath(selected) {
		return false, errors.New("invalid tracking selection")
	}
	if _, err := gitContext(ctx, root, "rev-parse", "--show-toplevel"); err != nil {
		store, openErr := safeio.Open(root)
		if openErr != nil {
			return false, openErr
		}
		defer store.Close()
		if _, markErr := store.EntryKind(".git"); errors.Is(markErr, fs.ErrNotExist) {
			return false, ctx.Err()
		}
		return false, errors.New("Git tracking state cannot be inspected")
	}
	raw, err := gitContext(ctx, root, "ls-files", "-z", "--", selected)
	return len(raw) > 0, err
}

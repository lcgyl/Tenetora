//go:build darwin || linux

package safeio

import (
	"context"
	"os"
)

func createDirectoryForSelection(ctx context.Context, parent *os.Root, name string, afterMkdir func() error) (*os.Root, error) {
	// The existing native mkdir/open helper supplies observation, not creator
	// identity. The separate opaque selection API enforces empty/private fences.
	return createPrivateDirectoryBeforeRoot(ctx, parent, name, afterMkdir)
}
func validateDirectorySelectionMode(facts MetadataFacts) error {
	if facts.Mode.Perm() != 0700 || facts.Mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return ErrChanged
	}
	return nil
}

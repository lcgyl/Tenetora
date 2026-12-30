//go:build windows

package safeio

import (
	"context"
	"os"
)

func createDirectoryForSelection(ctx context.Context, parent *os.Root, name string, afterMkdir func() error) (*os.Root, error) {
	return createPrivateDirectoryBeforeRoot(ctx, parent, name, afterMkdir)
}
func validateDirectorySelectionMode(facts MetadataFacts) error {
	// MetadataPrivateOwned rechecks the native owner/DACL. FileMode is not an ACL
	// proof on Windows; this selection API does not export creator authority.
	if !facts.OwnerVerified || facts.Kind != "directory" {
		return ErrChanged
	}
	return nil
}

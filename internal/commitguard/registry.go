package commitguard

import (
	"github.com/lcgyl/tenetora/internal/localenv"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// User-owned safety data is shared with its manager, never Python authority.
func protectedPaths(store *safeio.Store) ([]string, error) { return localenv.Read(store) }

func validateProtection(root string, expected localenv.Snapshot) error {
	store, err := safeio.Open(root)
	if err != nil {
		return err
	}
	defer store.Close()
	return localenv.ValidateSnapshot(store, expected)
}

package governance

import "github.com/lcgyl/tenetora/internal/safeio"

// OpenProjectRoot reuses the existing unredirected project selector. Opening
// a selected root is read-only and grants no mutation or execution authority.
func OpenProjectRoot(path string) (*safeio.Store, error) { return openClassificationRoot(path) }

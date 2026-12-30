package nativeinstall

import (
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// WindowsCurrentRetirement is derived from one retained original inspection.
// It grants retirement of the exact entries, never ownership by name pattern.
type WindowsCurrentRetirement struct {
	Directories  []safeio.WindowsDirectoryRetirement
	Publications []safeio.PublicationProof
	ParentOrigin *installcoord.ParentOriginRetirement
}

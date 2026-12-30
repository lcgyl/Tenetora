package nativeinstall

import (
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// WindowsCurrentOriginReference is issued by the original parent publisher.
// A prospective After authorizes recovery of that proposal only. Consumers
// that retire the public object require Confirmed and its original native facts.
type WindowsCurrentOriginReference = installcoord.WindowsOriginReference

// Issued by the actual parent publisher, including partial home controls.
type WindowsCurrentOriginCheckpoint struct {
	Reference   WindowsCurrentOriginReference `json:"reference"`
	Publication FreshPublication              `json:"publication"`
	StoreLock   safeio.WindowsRetirementFile  `json:"store_lock"`
}

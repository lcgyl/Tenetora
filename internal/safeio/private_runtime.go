package safeio

import (
	"bytes"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
)

// PrivateRuntimeImage is a fixed private tree, not a command or an executable
// trust decision. The nativeinstall caller must first seal/verify its source
// bundle and derive its home-bound receipt. This API never runs the bytes.
// Windows uses the existing protected current-user-only FA DACL for all four
// files, including the executable copies; Go display mode bits grant no rights.
type PrivateRuntimeImage struct {
	ReleaseID string
	Binary    []byte
	Manifest  []byte
	Receipt   []byte
}

// A published but unconfirmed tree is preserved. A same-release retry must
// confirm its original selected files and namespace barriers before success.
type PrivateRuntimeOutcome struct {
	Published        bool
	Durable          bool
	RecoveryRequired bool
	Stage            string
}

type PrivateRuntimeError struct {
	Outcome PrivateRuntimeOutcome
	Cause   error
}

func (e *PrivateRuntimeError) Error() string {
	if e.Outcome.RecoveryRequired {
		return "private runtime requires recovery at " + e.Outcome.Stage + ": " + e.Cause.Error()
	}
	return "private runtime publication failed: " + e.Cause.Error()
}
func (e *PrivateRuntimeError) Unwrap() error { return e.Cause }

var privateRuntimeRelease = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?-[0-9a-f]{64}$`)

func sealPrivateRuntimeImage(image PrivateRuntimeImage) (PrivateRuntimeImage, error) {
	if len(image.ReleaseID) > 220 || !privateRuntimeRelease.MatchString(image.ReleaseID) ||
		len(image.Binary) == 0 || len(image.Binary) > 64*1024*1024 ||
		len(image.Manifest) == 0 || len(image.Manifest) > 1024*1024 ||
		len(image.Receipt) == 0 || len(image.Receipt) > 1024*1024 {
		return PrivateRuntimeImage{}, errors.New("invalid bounded private runtime image")
	}
	image.Binary, image.Manifest, image.Receipt = bytes.Clone(image.Binary), bytes.Clone(image.Manifest), bytes.Clone(image.Receipt)
	return image, nil
}

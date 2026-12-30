package dshintegration

import "path/filepath"

// ValidateRecordedPatchProjection checks the retained v1 projection's grammar
// and selected native locators. It does not reconstruct its bytes with today's
// renderer and it supplies no ownership; callers require an immutable original
// intent and its terminal/controller witness before using a historical value.
func ValidateRecordedPatchProjection(raw []byte, profile, bundle, runtimeHome, osName string) error {
	recorded, err := decodePatchProjection(raw)
	if err != nil {
		return err
	}
	command, err := nativeCommand(runtimeHome, osName)
	if err != nil || recorded.CLI != command {
		return ErrProfile
	}
	selected, local, err := patchLocalLocator(recorded.Name, profile)
	if err != nil || !local {
		return ErrProfile
	}
	expected, err := patchCanonicalMissing(bundle, 0)
	if err != nil {
		return ErrProfile
	}
	// Resolve authored aliases to the selected directory/file, but never let
	// a redirected index.js nominate a different module as the expected file.
	entry := filepath.Join(expected, "index.js")
	if selected != expected && selected != entry {
		return ErrProfile
	}
	return nil
}

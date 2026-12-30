package safeio

import (
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
)

var windowsRemovalID = lazypattern.New(`^windows-v1-([0-9a-f]{16})-([0-9a-f]{32})$`)

func validWindowsRemovalID(value string) bool {
	parts := windowsRemovalID.FindStringSubmatch(value)
	return len(parts) == 3 && strings.Trim(parts[1], "0") != "" && strings.Trim(parts[2], "0") != ""
}

func nativeRemovalFields(proof RemovalProof) bool {
	return proof.FileID != "" || proof.ParentID != "" || proof.Anchor != "" || proof.ReceiptFileID != "" || proof.ParentSecurity != ""
}

// The explicit native fields select a separate versioned private profile.
// Empty omitempty fields preserve the original POSIX proof JSON exactly.
// Parsing these facts never reconstructs a capture or grants deletion rights.
func validateWindowsRemovalProof(proof RemovalProof) error {
	parent, _ := splitRelative(proof.Original)
	anchorParent, anchor := splitRelative(proof.Anchor)
	if parent != anchorParent || !publicationAnchor.MatchString(anchor) || !validWindowsRemovalID(proof.DirectoryID) || !validWindowsRemovalID(proof.FileID) || !validWindowsRemovalID(proof.ParentID) || !validWindowsRemovalID(proof.ReceiptFileID) {
		return errors.New("invalid private Windows publication removal identity")
	}
	if _, err := components(proof.Anchor); err != nil {
		return err
	}
	if proof.ParentSecurity != "" && !removalDigest.MatchString(proof.ParentSecurity) {
		return errors.New("invalid Windows removal parent access snapshot")
	}
	return nil
}

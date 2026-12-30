package releasefetch

import (
	"errors"
	"strings"
)

const maxNativeVersionBytes = 150

// NativeVersion is a released Go version: X.Y.Z or X.Y.Z-preview.N.
// Its original text is preserved, while numeric fields are normalized for
// comparison without machine-integer limits.
type NativeVersion struct {
	text     string
	base     [3]string
	sequence string
}

// ParseNativeVersion accepts bounded ASCII decimal release versions. Preview
// sequences must be positive; development and other prerelease forms are not
// released versions.
func ParseNativeVersion(text string) (NativeVersion, error) {
	invalid := func() (NativeVersion, error) {
		return NativeVersion{}, errors.New("invalid native release version")
	}
	if text == "" || len(text) > maxNativeVersionBytes {
		return invalid()
	}
	base, sequence, preview := strings.Cut(text, "-preview.")
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return invalid()
	}
	version := NativeVersion{text: text}
	for i, part := range parts {
		value, ok := nativeDecimal(part)
		if !ok {
			return invalid()
		}
		version.base[i] = value
	}
	if preview {
		value, ok := nativeDecimal(sequence)
		if !ok || value == "0" {
			return invalid()
		}
		version.sequence = value
	}
	return version, nil
}

// String returns the original released version text.
func (version NativeVersion) String() string { return version.text }

// Channel returns stable or preview, or an empty string for the zero value.
func (version NativeVersion) Channel() string {
	if version.text == "" {
		return ""
	}
	if version.sequence != "" {
		return "preview"
	}
	return "stable"
}

// CompareNativeVersions returns -1, 0 or 1 using the legacy release order:
// numeric base first, then stable before preview, then numeric preview sequence.
// This intentionally differs from semantic version prerelease ordering.
func CompareNativeVersions(left, right string) (int, error) {
	leftVersion, err := ParseNativeVersion(left)
	if err != nil {
		return 0, err
	}
	rightVersion, err := ParseNativeVersion(right)
	if err != nil {
		return 0, err
	}
	for i := range leftVersion.base {
		if order := compareNativeDecimal(leftVersion.base[i], rightVersion.base[i]); order != 0 {
			return order, nil
		}
	}
	if leftVersion.sequence == "" {
		if rightVersion.sequence == "" {
			return 0, nil
		}
		return -1, nil
	}
	if rightVersion.sequence == "" {
		return 1, nil
	}
	return compareNativeDecimal(leftVersion.sequence, rightVersion.sequence), nil
}

func nativeDecimal(text string) (string, bool) {
	if text == "" {
		return "", false
	}
	for i := range text {
		if text[i] < '0' || text[i] > '9' {
			return "", false
		}
	}
	normalized := strings.TrimLeft(text, "0")
	if normalized == "" {
		return "0", true
	}
	return normalized, true
}

func compareNativeDecimal(left, right string) int {
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}

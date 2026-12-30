//go:build windows

package safeio

import "path"

// The fixed inventory uses canonical relative parent edges. Native checks walk
// these edges from retained original directory handles, never Root.Name paths.
func parentRelativeOf(relative string) string {
	if relative == "" {
		return ""
	}
	parent := path.Dir(relative)
	if parent == "." {
		return ""
	}
	return parent
}

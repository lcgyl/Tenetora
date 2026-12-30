//go:build windows

package safeio

import "os"

// Observe exact native access policy without granting private ownership.
func directorySecurityState(file *os.File) (string, error) {
	return windowsSecuritySnapshot(file)
}

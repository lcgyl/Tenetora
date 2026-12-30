//go:build !windows

package safeio

import "os"

// POSIX mode facts remain part of directoryVersion's existing contract.
func directorySecurityState(*os.File) (string, error) { return "", nil }

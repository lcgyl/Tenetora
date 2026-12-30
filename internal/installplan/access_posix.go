//go:build darwin || linux

package installplan

import "syscall"

// Access is a read-only access-rights query, not a temporary write probe.
func directoryWritable(path string) bool { return syscall.Access(path, 3) == nil }

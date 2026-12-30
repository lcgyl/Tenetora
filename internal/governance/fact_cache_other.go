//go:build !darwin && !linux

package governance

import "io/fs"

// Without a reliable change-time identity, recompute from actual bytes. T17
// supplies native Windows filesystem primitives; compilation is not validation.
func factSignature(fs.FileInfo) string { return "" }

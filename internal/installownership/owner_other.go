//go:build !darwin && !linux

package installownership

import "io/fs"

// Historical/foreign layouts do not acquire native Windows ownership from
// FileInfo or synthetic POSIX bits. The explicit native execution set uses the
// shared retained MetadataPrivateOwned carrier in native_witness.go instead.
func ownedByCurrentUser(fs.FileInfo) bool { return false }

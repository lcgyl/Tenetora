//go:build !darwin && !linux

package nativeinstall

import "io/fs"

// Native Windows v2 uses ordinary copy-exe metadata and never adopts a link.
func nativeLinkOwner(fs.FileInfo) bool { return false }

func nativeLinkIdentity(fs.FileInfo) string { return "" }

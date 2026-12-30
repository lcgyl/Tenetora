//go:build !windows

package safeio

import "os"

func openStoreRoot(path string, _ bool) (*os.Root, error) { return os.OpenRoot(path) }

// OpenRemovalInputRoot has no Windows sharing requirement off Windows.
func OpenRemovalInputRoot(path string) (*Store, error) { return OpenInput(path) }

func openSharedInputDirectory(parent *os.Root, name string) (*os.Root, error) {
	return openInputDirectory(parent, name)
}
func inputSharedFileIDAt(parent *os.Root, name string, expected *os.File) (string, error) {
	return publicationFileIDAt(parent, name, expected)
}

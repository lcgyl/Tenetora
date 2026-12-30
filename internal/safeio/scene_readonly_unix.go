//go:build darwin || linux

package safeio

import (
	"errors"
	"os"
)

func protectSceneFileFromRemoval(*sceneEntry) (func() error, error) { return nil, nil }

func protectSceneDirectory(file *os.File, entry *sceneEntry) (sceneDirectoryProtection, error) {
	// Keep a separately opened descriptor for the same original object. It
	// supports fchmod on Linux, unlike an O_PATH metadata-only descriptor.
	copy, err := os.Open(file.Name())
	if err != nil {
		return sceneDirectoryProtection{}, err
	}
	id, err := publicationHandleID(copy)
	if err != nil || id != entry.id() {
		copy.Close()
		return sceneDirectoryProtection{}, ErrChanged
	}
	security, err := sceneSecurity(copy)
	if err != nil || security != entry.security {
		return sceneDirectoryProtection{}, errors.Join(ErrChanged, err, copy.Close())
	}
	mode := entry.info.Mode().Perm()
	if err := copy.Chmod(mode &^ 0222); err != nil {
		copy.Close()
		return sceneDirectoryProtection{}, err
	}
	return sceneDirectoryProtection{entry: entry, restore: func() error { return copy.Chmod(mode) }, close: copy.Close}, nil
}

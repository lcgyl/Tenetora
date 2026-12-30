//go:build !windows

package safeio

import (
	"errors"
	"os"
)

func holdSceneWorkspace(parent *os.Root, name string, entry *sceneEntry) (func() error, error) {
	file, err := parent.Open(name)
	if err != nil {
		return nil, err
	}
	id, idErr := publicationHandleID(file)
	security, securityErr := sceneSecurity(file)
	if idErr != nil || securityErr != nil || id != entry.id() || security != entry.security {
		return nil, errors.Join(ErrChanged, idErr, securityErr, file.Close())
	}
	return file.Close, nil
}

//go:build windows

package safeio

import (
	"errors"
	"os"
	"syscall"
)

func holdSceneWorkspace(parent *os.Root, name string, entry *sceneEntry) (close func() error, returned error) {
	pinned, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, pinned.Close()) }()
	file, err := windowsOpenLeaf(pinned, name, 1|windowsReadControl|windowsReadAttributes, windowsFileOpen, windowsDirectoryFile,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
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

package safeio

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"syscall"
)

func platformOperationSupported(operation mutationOperation, mode fs.FileMode) error {
	switch operation {
	case privateDirectoryOperation:
		if mode == 0700 {
			return nil
		}
	case privateLockOperation:
		return nil
	case privatePublicationOperation, retainedPublicationOperation:
		if mode == 0600 {
			return nil
		}
	case authoredReplacementOperation:
		if mode == 0600 || mode == 0644 || mode == 0666 {
			return nil
		}
	}
	return errWindowsWriteIntegration // Ordinary creation and general mutation remain gated.
}

func logicalFileMode(file *os.File, _ fs.FileInfo) (fs.FileMode, error) {
	if err := applyPublicationMode(file, 0600); err != nil {
		return 0, err
	}
	return 0600, nil
}

func internalReadPurpose() InputPurpose { return InputPrivateState }
func privateDirectoryProfile(root *os.Root) error {
	file, _, err := windowsPinnedDirectory(root)
	if err != nil {
		return err
	}
	defer file.Close()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	return windowsValidatePrivate(file, user)
}

func nativeProofID(value string) bool {
	if !strings.HasPrefix(value, "windows-v1-") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(value, "windows-v1-"), "-")
	if len(parts) != 2 || len(parts[0]) != 16 || len(parts[1]) != 32 || strings.ToLower(value) != value {
		return false
	}
	for _, part := range parts {
		if _, err := hex.DecodeString(part); err != nil || strings.Trim(part, "0") == "" {
			return false
		}
	}
	return true
}

func applyPublicationMode(file *os.File, mode fs.FileMode) error {
	if mode != 0600 {
		return errors.New("Windows publication supports only the explicit private-file profile")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
		return err
	}
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_READONLY) != 0 {
		return ErrChanged
	}
	return nil // Native profile was created atomically; never repair an existing DACL.
}

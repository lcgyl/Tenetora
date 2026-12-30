package safeio

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// This private cleanup is bound to one retained original, not a general remove
// request. No path-only fallback is used when handle disposition is unavailable.
func platformRemoveHeldFile(root *os.Root, name string, original *retainedInput) error {
	return windowsDisposeHeld(root, name, original.file, original.id, false)
}
func removeHeldPublication(root *os.Root, name string, original *os.File, id string) error {
	return windowsDisposeHeld(root, name, original, id, false)
}

func removeProfiledPublication(root *os.Root, name string, original *os.File, id, profile string) error {
	return windowsDisposeHeldProfile(root, name, original, id, false, profile)
}

func platformRemoveHeldDirectory(parent *os.Root, name string, original *os.Root) (returned error) {
	file, id, err := windowsPinnedDirectory(original)
	if err != nil {
		return err
	}
	applied := false
	defer func() { returned = retainNamespaceEffects(errors.Join(returned, file.Close()), applied) }()
	err = windowsDisposeHeld(parent, name, file, id.String(), true)
	applied = err == nil
	return err
}

func windowsDisposeHeld(root *os.Root, name string, originalFile *os.File, originalID string, directory bool) (returned error) {
	return windowsDisposeHeldProfile(root, name, originalFile, originalID, directory, "")
}

func windowsDisposeHeldProfile(root *os.Root, name string, originalFile *os.File, originalID string, directory bool, profile string) (returned error) {
	applied := false
	defer func() { returned = retainNamespaceEffects(returned, applied) }()
	pinned, _, err := windowsPinnedDirectory(root)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, pinned.Close()) }()
	err = windowsDisposeHeldNativeProfile(pinned, name, originalFile, originalID, directory, profile)
	applied = err == nil
	return err
}

func windowsDisposeHeldNativeProfile(pinned *os.File, name string, originalFile *os.File, originalID string, directory bool, profile string) (returned error) {
	return windowsDisposeHeldNativeProfileChecked(pinned, name, originalFile, originalID, directory, profile, nil)
}

// beforeClose is a bounded same-package observation seam only.
func windowsDisposeHeldNativeProfileChecked(pinned *os.File, name string, originalFile *os.File, originalID string, directory bool, profile string, beforeClose func(*os.File) error) (returned error) {
	applied := false
	defer func() { returned = retainNamespaceEffects(returned, applied) }()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	actual, err := publicationHandleID(originalFile)
	if err != nil || actual != originalID {
		return errors.Join(ErrChanged, err)
	}
	options := uint32(windowsNonDirectory)
	if directory {
		options = windowsDirectoryFile
	}
	file, err := windowsOpenLeaf(pinned, name, 0x00010000|windowsReadAttributes|windowsReadControl,
		windowsFileOpen, options, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	if err != nil {
		return err
	}
	// POSIX disposition removes the link when this disposition handle closes.
	// A successful NtSet result alone is not completion of that cleanup.
	defer func() { returned = errors.Join(returned, file.Close()) }()
	if err := windowsDisposeNativeOriginal(pinned, name, file, originalID, directory, profile); err != nil {
		return err
	}
	applied = true
	if beforeClose != nil {
		return beforeClose(file)
	}
	return nil
}

func windowsDisposeNativeOriginal(pinned *os.File, name string, file *os.File, originalID string, directory bool, profile string) error {
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	var actual string
	actual, err = publicationHandleID(file)
	if err != nil || actual != originalID {
		return errors.Join(ErrChanged, err)
	}
	if err := windowsCheckNativeName(pinned, name, originalID); err != nil {
		return err
	}
	if profile == "" {
		if err := windowsValidatePrivate(file, user); err != nil {
			return err
		}
	} else {
		if directory || !windowsProfileSealValid(profile) {
			return ErrChanged
		}
		current, err := windowsReadAccessProfile(file, originalID)
		if err != nil || current.seal != profile {
			return errors.Join(ErrChanged, err)
		}
	}
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	flags := uint32(1 | 2) // FILE_DISPOSITION_DELETE | POSIX_SEMANTICS: exact opened link.
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 64)
	runtime.KeepAlive(file)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if status == 0x103 {
		return errors.New("private cleanup disposition unexpectedly pending")
	}
	return nil
}

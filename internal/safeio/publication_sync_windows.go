package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// This path consumes the already selected publication version. The private
// runtime flush deliberately keeps its separate owner/protected-DACL policy.
func syncPublicationVersion(ctx context.Context, held *fixedInput, fence func() error) (func() error, func() error, error) {
	return syncWindowsPublicationVersion(ctx, held, fence, nil)
}

type windowsPublicationFlushHooks struct {
	beforeSync func(*os.File) error
	afterSync  func(*os.File) error
}

type windowsPublicationChangeVersion struct {
	id                      string
	creation, write, change int64
	size                    int64
	attributes, links       uint32
}

// Last-write and change times catch a write-and-restore across the real flush.
// Shared documents have retained hard-link anchors, so record their link count
// rather than imposing the runtime tree's single-link private-file contract.
func windowsPublicationVersion(file *os.File) (windowsPublicationChangeVersion, error) {
	var result windowsPublicationChangeVersion
	id, err := publicationHandleID(file)
	if err != nil {
		return result, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
		return result, err
	}
	var basic struct {
		creation, access, write, change int64
		attributes, padding             uint32
	}
	proc, err := windowsProc("kernel32.dll", "GetFileInformationByHandleEx")
	if err != nil {
		return result, err
	}
	ok, _, callErr := proc.Call(file.Fd(), 0, uintptr(unsafe.Pointer(&basic)), unsafe.Sizeof(basic))
	runtime.KeepAlive(file)
	if ok == 0 {
		return result, windowsBOOLFailure(callErr)
	}
	if basic.write <= 0 || basic.change <= 0 || basic.attributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return result, ErrChanged
	}
	result = windowsPublicationChangeVersion{id: id, creation: basic.creation, write: basic.write, change: basic.change, size: int64(uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)), attributes: basic.attributes, links: info.NumberOfLinks}
	return result, nil
}

func syncWindowsPublicationVersion(ctx context.Context, held *fixedInput, fence func() error, hooks *windowsPublicationFlushHooks) (guard func() error, release func() error, returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if held == nil || held.retainedInput == nil || held.retainedObject == nil || fence == nil || !nativeProofID(held.version.ID) || held.id != held.version.ID || held.sha != held.version.SHA || !platformValidProfile(held.version.Mode, held.version.NativeProfile) {
		return nil, nil, ErrChanged
	}
	expected := held.version
	var profile *windowsAuthoredProfile
	if expected.NativeProfile != "" {
		var ok bool
		profile, ok = held.nativeProfile.(*windowsAuthoredProfile)
		if !ok || profile == nil || profile.id != expected.ID || held.profileMode != expected.Mode || profile.Seal() != expected.NativeProfile {
			return nil, nil, ErrChanged
		}
	} else if held.nativeProfile != nil || expected.Mode != 0600 {
		return nil, nil, ErrChanged
	}
	checkProfile := func(file *os.File) error {
		actual, err := publicationHandleID(file)
		if err != nil || actual != expected.ID {
			return errors.Join(ErrChanged, err)
		}
		if profile == nil {
			return applyPublicationMode(file, 0600)
		}
		if err := profile.Check(); err != nil {
			return err
		}
		actualProfile, err := windowsReadAccessProfile(file, expected.ID)
		if err != nil || actualProfile.seal != expected.NativeProfile {
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
	if err := fence(); err != nil {
		return nil, nil, err
	}
	originalMetadata := held.file
	if profile != nil {
		originalMetadata = profile.original
	}
	if err := checkProfile(originalMetadata); err != nil {
		return nil, nil, err
	}
	before, err := windowsPublicationVersion(held.file)
	if err != nil || before.id != expected.ID || before.size != held.size {
		return nil, nil, errors.Join(ErrChanged, err)
	}
	guard = func() error {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkProfile(originalMetadata); err != nil {
			return err
		}
		after, err := windowsPublicationVersion(held.file)
		if err != nil || after != before {
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
	// Reopen the original live object. The pathname and a copied descriptor
	// cannot choose this writable handle or confer the selected identity.
	writer, err := windowsReopenProfileHandle(held.file, syscall.GENERIC_WRITE|windowsReadAttributes|windowsReadControl)
	if err != nil {
		return nil, nil, err
	}
	closed := false
	defer func() {
		if !closed {
			returned = errors.Join(returned, writer.Close())
		}
	}()
	checkWriter := func() error {
		if err := fence(); err != nil {
			return err
		}
		if err := guard(); err != nil {
			return err
		}
		if err := checkProfile(writer); err != nil {
			return err
		}
		actual, err := windowsPublicationVersion(writer)
		if err != nil || actual != before {
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
	if hooks != nil && hooks.beforeSync != nil {
		if err := hooks.beforeSync(writer); err != nil {
			return nil, nil, err
		}
	}
	if err := checkWriter(); err != nil {
		return nil, nil, err
	}
	if err := writer.Sync(); err != nil {
		return nil, nil, err
	}
	if hooks != nil && hooks.afterSync != nil {
		if err := hooks.afterSync(writer); err != nil {
			return nil, nil, err
		}
	}
	if err := checkWriter(); err != nil {
		return nil, nil, err
	}
	closeErr := writer.Close()
	closed = true
	if closeErr != nil {
		return nil, nil, closeErr
	}
	if err := fence(); err != nil {
		return nil, nil, err
	}
	if err := guard(); err != nil {
		return nil, nil, err
	}
	sealed, err := windowsPublicationReadSeal(held.file)
	if err != nil {
		return nil, nil, err
	}
	retained := false
	defer func() {
		if !retained {
			returned = errors.Join(returned, sealed.Close())
		}
	}()
	if err := checkProfile(sealed); err != nil {
		return nil, nil, err
	}
	sealedVersion, err := windowsPublicationVersion(sealed)
	if err != nil || sealedVersion != before {
		return nil, nil, errors.Join(ErrChanged, err)
	}
	versionGuard := guard
	guard = func() error {
		if err := versionGuard(); err != nil {
			return err
		}
		if err := checkProfile(sealed); err != nil {
			return err
		}
		current, err := windowsPublicationVersion(sealed)
		if err != nil || current != before {
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
	if err := fence(); err != nil {
		return nil, nil, err
	}
	if err := guard(); err != nil {
		return nil, nil, err
	}
	// Keep the original read seal through all namespace barriers. It denies
	// new data writers without imposing a private DACL on the shared file.
	retained = true
	return guard, sealed.Close, nil
}

func windowsPublicationReadSeal(original *os.File) (*os.File, error) {
	proc, err := windowsProc("kernel32.dll", "ReOpenFile")
	if err != nil {
		return nil, err
	}
	handle, _, callErr := proc.Call(original.Fd(), syscall.GENERIC_READ|windowsReadAttributes|windowsReadControl, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_DELETE, syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	runtime.KeepAlive(original)
	if handle == 0 || syscall.Handle(handle) == syscall.InvalidHandle {
		return nil, windowsBOOLFailure(callErr)
	}
	file := os.NewFile(handle, "retained-publication-read-seal")
	if file == nil {
		syscall.CloseHandle(syscall.Handle(handle))
		return nil, os.ErrInvalid
	}
	if err := syscall.SetHandleInformation(syscall.Handle(handle), syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

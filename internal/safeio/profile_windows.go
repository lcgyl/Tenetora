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

func windowsProfileSealValid(seal string) bool {
	const prefix = "windows-file-access-v1-"
	if !strings.HasPrefix(seal, prefix) || len(seal) != len(prefix)+64 || strings.ToLower(seal) != seal {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(seal, prefix))
	return err == nil
}

func platformValidProfile(mode uint32, seal string) bool {
	if seal == "" {
		return mode == 0600
	}
	return (mode == 0600 || mode == 0644 || mode == 0666) && windowsProfileSealValid(seal)
}

func platformAllowForeignPrevious(expected fixedVersion) bool { return expected.NativeProfile == "" }

func windowsProfileCopySupported(profile *windowsAuthoredProfile, mode fs.FileMode) error {
	if mode != 0600 && mode != 0644 && mode != 0666 {
		return errWindowsAuthoredProfile
	}
	p := profile.selected
	if p.attributes&^windowsCopyFileAttributes != 0 || p.attributes&syscall.FILE_ATTRIBUTE_READONLY != 0 || p.control&4 == 0 || p.dacl == nil {
		return errWindowsAuthoredProfile
	}
	for pos := 8; pos < len(p.policySACL); {
		if p.policySACL[pos] != 0x11 && p.policySACL[pos] != 0x12 {
			return errWindowsAuthoredProfile
		}
		pos += int(uint16(p.policySACL[pos+2]) | uint16(p.policySACL[pos+3])<<8)
	}
	if mode == 0600 {
		return windowsValidatePrivate(profile.original, profile.actor)
	}
	return nil
}

func platformMutationProfile(input *retainedInput, expected, target fs.FileMode) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if input.purpose != InputAuthored || input.privateOwned != nil {
		if expected != input.info.Mode().Perm() && expected != 0600 {
			return ErrChanged
		}
		if target != 0600 {
			return errWindowsWriteIntegration
		}
		return nil
	}
	// 0666 is Go's display observation; 0644 is an existing SDK business tag.
	// Neither proves a DACL. They are accepted only with the selected native
	// profile below, and never request a change to that profile.
	if expected != input.info.Mode().Perm() && expected != 0644 && expected != 0600 {
		return ErrChanged
	}
	if input.nativeProfile == nil {
		selected, err := selectWindowsAuthoredProfile(input.file, input.id)
		if err != nil {
			return err
		}
		if err := windowsProfileCopySupported(selected, target); err != nil {
			selected.Close()
			return err
		}
		if expected == 0600 {
			if err := windowsValidatePrivate(selected.original, selected.actor); err != nil {
				selected.Close()
				return err
			}
		}
		input.nativeProfile = selected
	}
	selected, ok := input.nativeProfile.(*windowsAuthoredProfile)
	if !ok {
		return ErrChanged
	}
	if err := selected.Check(); err != nil {
		return err
	}
	if expected == 0600 {
		if err := applyPublicationMode(selected.original, 0600); err != nil {
			return err
		}
	}
	if err := windowsProfileCopySupported(selected, target); err != nil {
		return err
	}
	input.profileMode = uint32(expected)
	return nil
}

func windowsPrivateReadMode(input *retainedInput) error {
	reader, err := windowsReopenProfileHandle(input.file, windowsReadControl|windowsReadAttributes)
	if err != nil {
		return err
	}
	defer reader.Close()
	if err := checkNamedNativeProfileID(reader, input.id); err != nil {
		return err
	}
	return applyPublicationMode(reader, 0600)
}

func checkNamedNativeProfileID(file *os.File, id string) error {
	actual, err := publicationHandleID(file)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func platformReadVersionProfile(input *retainedInput, mode uint32, seal string, known bool) (uint32, string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if known && !platformValidProfile(mode, seal) {
		return 0, "", errWindowsWriteIntegration
	}
	if seal == "" {
		if err := windowsPrivateReadMode(input); err == nil {
			if !known || mode == 0600 {
				return 0600, "", nil
			}
		}
		if known {
			return 0, "", ErrChanged
		}
	}
	selected, err := selectWindowsAuthoredProfile(input.file, input.id)
	if err != nil {
		return 0, "", err
	}
	if known && (selected.Seal() != seal || mode == 0600 && applyPublicationMode(selected.original, 0600) != nil) {
		selected.Close()
		return 0, "", ErrChanged
	}
	if input.nativeProfile != nil {
		input.nativeProfile.Close()
	}
	input.nativeProfile = selected
	if !known {
		mode = uint32(input.info.Mode().Perm())
	}
	input.profileMode = mode
	return mode, selected.Seal(), nil
}

func platformPreparedPublication(input *fixedInput, typed bool, mode fs.FileMode) error {
	if input != nil && input.nativeProfile != nil {
		if !typed {
			return errWindowsWriteIntegration
		}
		profile, ok := input.nativeProfile.(*windowsAuthoredProfile)
		if !ok {
			return ErrChanged
		}
		return windowsProfileCopySupported(profile, mode)
	}
	if mode != 0600 {
		return errWindowsWriteIntegration
	}
	return nil
}

func platformPrepareCandidate(file *os.File, input *fixedInput, mode fs.FileMode) (nativeInputProfile, func() error, error) {
	return prepareWindowsCandidateProfile(file, input, mode, nil)
}

// afterCopy is a bounded same-package fault seam; production always uses nil.
func prepareWindowsCandidateProfile(file *os.File, input *fixedInput, mode fs.FileMode, afterCopy func(*os.File) error) (nativeInputProfile, func() error, error) {
	if input == nil || input.nativeProfile == nil {
		return nil, nil, applyPublicationMode(file, mode)
	}
	selected, ok := input.nativeProfile.(*windowsAuthoredProfile)
	if !ok {
		return nil, nil, ErrChanged
	}
	if err := windowsProfileCopySupported(selected, mode); err != nil {
		return nil, nil, err
	}
	id, err := publicationHandleID(file)
	if err != nil {
		return nil, nil, err
	}
	candidate, err := selectWindowsProfileCandidate(file, id)
	if err != nil {
		return nil, nil, err
	}
	applyErr := candidate.Apply(selected)
	if applyErr == nil && afterCopy != nil {
		applyErr = afterCopy(candidate.file)
	}
	if applyErr != nil && !candidate.mutated {
		return nil, candidate.Close, applyErr
	}
	profile, err := windowsProfileFromGranted(candidate.file, id, candidate.actor, selected.selected)
	return profile, candidate.Close, errors.Join(applyErr, err)
}

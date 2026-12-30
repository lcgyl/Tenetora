package safeio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

func (s *Store) CaptureLegacyRetirementSource(ctx context.Context, original *os.Root) (LegacyRetirementSource, error) {
	if err := ctx.Err(); err != nil {
		return LegacyRetirementSource{}, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if original == nil {
		return LegacyRetirementSource{}, ErrChanged
	}
	if err := s.prepareInputRoot(); err != nil {
		return LegacyRetirementSource{}, err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := s.checkInputRoot(); err != nil {
		return LegacyRetirementSource{}, err
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return LegacyRetirementSource{}, err
	}
	root, err := openMetadataObject(s.root, ".", true, MetadataOwnedDirectory)
	if err != nil {
		return LegacyRetirementSource{}, err
	}
	defer root.Close()
	source, err := openMetadataObject(original, ".", true, MetadataOwnedDirectory)
	if err != nil {
		return LegacyRetirementSource{}, err
	}
	defer source.Close()
	sourceID, sourceProfile, err := windowsLegacyDirectoryProfile(source, user)
	if err != nil {
		return LegacyRetirementSource{}, err
	}
	rootID, rootProfile, err := windowsLegacyDirectoryProfile(root, user)
	if err != nil {
		return LegacyRetirementSource{}, err
	}
	selected := LegacyRetirementSource{DirectoryID: sourceID, DirectoryProfile: sourceProfile, RootID: rootID, RootProfile: rootProfile}
	if !selected.Valid() {
		return LegacyRetirementSource{}, ErrChanged
	}
	if err := windowsCheckLegacyDirectory(s.root, legacyRetirementSourceName, user, sourceID, sourceProfile); err != nil {
		return LegacyRetirementSource{}, err
	}
	return selected, errors.Join(ctx.Err(), s.checkInputRoot())
}

// RetireLegacyDirectory moves the original .harness under its authenticated
// intent or reestablishes both namespace barriers after an interrupted move.
func (s *Store) RetireLegacyDirectory(ctx context.Context, original *os.Root, expected LegacyRetirementSource, intent PublicationProof) error {
	return s.retireLegacyDirectoryWindows(ctx, original, expected, intent, nil)
}

func (s *Store) retireLegacyDirectoryWindows(ctx context.Context, original *os.Root, expected LegacyRetirementSource, intent PublicationProof, afterRename func() error) (returned error) {
	archive, err := s.legacyRetirementArchive(ctx, expected, intent)
	if err != nil {
		return err
	}
	if original == nil || intent.ParentID == expected.RootID || intent.ParentID == expected.DirectoryID {
		return ErrChanged
	}
	if err := s.prepareInputRoot(); err != nil {
		return err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.checkInputRoot(); err != nil {
		return err
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	origin, sourceName, err := s.parent(legacyRetirementSourceName, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, origin.Close()) }()
	destination, archiveName, err := s.parent(archive, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, destination.Close()) }()
	target, err := selectWindowsCreationParent(ctx, destination)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, target.file.Close()) }()
	if target.id.String() != intent.ParentID {
		return ErrChanged
	}
	root, err := openMetadataObject(origin, ".", true, MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	if err := windowsCheckLegacyProfile(root, user, expected.RootID, expected.RootProfile); err != nil {
		return err
	}
	source, err := openMetadataObject(original, ".", true, MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, source.Close()) }()
	if err := windowsCheckLegacyProfile(source, user, expected.DirectoryID, expected.DirectoryProfile); err != nil {
		return err
	}
	sourceVolume, err := windowsHandleIdentity(source, true)
	if err != nil || sourceVolume.Volume != target.id.Volume {
		return errors.Join(ErrChanged, err)
	}
	for _, parent := range []*os.File{root, target.file} {
		device, err := windowsQueryNamespaceDevice(parent)
		if err != nil {
			return windowsBarrierUnavailable("filesystem-device-unavailable", err)
		}
		if !windowsNamespaceDeviceSupported(device) {
			return windowsBarrierUnavailable("requires-local-ntfs", nil)
		}
	}
	pinnedDestinationProfile, err := windowsPrivateObjectState(syscall.Handle(target.file.Fd()), 1, user, 0x001f01ff)
	runtime.KeepAlive(target.file)
	if err != nil {
		return err
	}
	// Acquire the same native gates used by writers, in stable identity order.
	first, second := origin, destination
	if intent.ParentID < expected.RootID {
		first, second = second, first
	}
	releaseGates, err := s.inputGateOutsideLocks(ctx, first,
		func(pinned *os.Root) (func() error, error) {
			releaseFirst, err := fixedGate(ctx, pinned, true)
			if err != nil {
				return nil, err
			}
			releaseSecond, err := fixedGate(ctx, second, true)
			if err != nil {
				return nil, mergeCompletion(err, releaseFirst())
			}
			return func() error { return mergeCompletion(releaseSecond(), releaseFirst()) }, nil
		}, s.inputLifetime.RUnlock, s.inputLifetime.RLock)
	if err != nil {
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, releaseGates())
	}()

	checkSelectedParents := func() error {
		if err := s.checkInputRoot(); err != nil {
			return err
		}
		if err := windowsCheckLegacyProfile(root, user, expected.RootID, expected.RootProfile); err != nil {
			return err
		}
		if err := windowsCheckLegacyProfile(source, user, expected.DirectoryID, expected.DirectoryProfile); err != nil {
			return err
		}
		if err := target.check(ctx); err != nil {
			return err
		}
		live, _, err := s.parent(intent.Path, false)
		if err != nil {
			return err
		}
		if err := errors.Join(sameDirectoryRoots(destination, live), live.Close()); err != nil {
			return err
		}
		profile, err := windowsPrivateObjectState(syscall.Handle(target.file.Fd()), 1, user, 0x001f01ff)
		runtime.KeepAlive(target.file)
		if err != nil || profile != pinnedDestinationProfile {
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
	if err := checkSelectedParents(); err != nil {
		return err
	}
	_, intentName := splitRelative(intent.Path)
	_, retainedIntent, err := selectExpectedFileVersion(ctx, destination, intentName, strictjson.MaxBytes, publicationVersion(intent))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, retainedIntent.Close()) }()
	if retainedIntent.version != publicationVersion(intent) {
		return ErrChanged
	}
	checkParents := func() error {
		if err := checkSelectedParents(); err != nil {
			return err
		}
		return retainedIntent.check(ctx, destination, intentName, strictjson.MaxBytes)
	}
	if err := checkParents(); err != nil {
		return err
	}
	_, sourceErr := origin.Lstat(sourceName)
	switch {
	case sourceErr == nil:
		if err := legacyRetirementAbsent(destination, archiveName); err != nil {
			return err
		}
		if err := windowsRenameLegacyDirectory(ctx, root, sourceName, target, archiveName, user, expected, checkParents); err != nil {
			return err
		}
		if afterRename != nil {
			if err := afterRename(); err != nil {
				return err
			}
		}
	case !errors.Is(sourceErr, fs.ErrNotExist):
		return sourceErr
	}
	checkArchived := func() error {
		if err := checkParents(); err != nil {
			return err
		}
		if err := legacyRetirementAbsent(origin, sourceName); err != nil {
			return err
		}
		return windowsCheckLegacyDirectory(destination, archiveName, user, expected.DirectoryID, expected.DirectoryProfile)
	}
	if err := checkArchived(); err != nil {
		return err
	}
	if err := errors.Join(syncDirectory(origin), syncDirectory(destination)); err != nil {
		return err
	}
	return checkArchived()
}

func windowsCheckLegacyDirectory(parent *os.Root, name string, user *syscall.SID, id, profile string) (returned error) {
	current, err := openMetadataObject(parent, name, true, MetadataOwnedDirectory)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	defer func() { returned = errors.Join(returned, current.Close()) }()
	return windowsCheckLegacyProfile(current, user, id, profile)
}

func windowsCheckLegacyProfile(file *os.File, user *syscall.SID, id, profile string) error {
	actualID, actualProfile, err := windowsLegacyDirectoryProfile(file, user)
	if err != nil || actualID != id || actualProfile != profile {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func windowsRenameLegacyDirectory(ctx context.Context, origin *os.File, sourceName string, target *windowsCreationParent, archiveName string, user *syscall.SID, expected LegacyRetirementSource, checkParents func() error) (returned error) {
	// The named relative open binds this directory entry to DELETE authority
	// and refuses a sharing conflict before attempting the native rename.
	source, err := windowsOpenLeaf(origin, sourceName, 0x00010000|windowsReadControl|windowsReadAttributes, windowsFileOpen, windowsDirectoryFile, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, source.Close()) }()
	if err := checkParents(); err != nil {
		return err
	}
	if err := windowsCheckLegacyProfile(source, user, expected.DirectoryID, expected.DirectoryProfile); err != nil {
		return err
	}
	text, err := windowsLeaf(archiveName)
	if err != nil {
		return err
	}
	value := windowsNameInformation{RootDirectory: syscall.Handle(target.file.Fd()), FileNameLength: uint32((len(text) - 1) * 2)}
	copy(value.FileName[:], text)
	rename, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var ios windowsIOStatus
	status, _, _ := rename.Call(source.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), 10)
	runtime.KeepAlive(source)
	runtime.KeepAlive(target)
	runtime.KeepAlive(value)
	if status != 0 || ios.Status != 0 {
		if int32(uint32(status)) < 0 {
			return windowsNTError(status)
		}
		if int32(uint32(ios.Status)) < 0 {
			return windowsNTError(ios.Status)
		}
		return errors.New("legacy directory rename did not complete synchronously")
	}
	return nil
}

func windowsLegacyDirectoryProfile(file *os.File, user *syscall.SID) (string, string, error) {
	return windowsDirectoryProfile(file, user, false)
}

// An ordinary transaction parent may be the existing SYSTEM-owned user
// profile. Legacy directory retirement still requires current-user ownership.
func windowsOrdinaryDirectoryProfile(file *os.File, user *syscall.SID) (string, string, error) {
	return windowsDirectoryProfile(file, user, true)
}

func windowsDirectoryProfile(file *os.File, user *syscall.SID, ordinary bool) (string, string, error) {
	id, err := windowsHandleIdentity(file, true)
	if err != nil {
		return "", "", err
	}
	attributes, err := metadataAttributes(file)
	if err != nil {
		return "", "", err
	}
	get, err := windowsProc("advapi32.dll", "GetSecurityInfo")
	if err != nil {
		return "", "", err
	}
	var allocation unsafe.Pointer
	status, _, _ := get.Call(file.Fd(), 1, windowsAccessSecurityInformation, 0, 0, 0, 0, uintptr(unsafe.Pointer(&allocation)))
	runtime.KeepAlive(file)
	if status != 0 {
		return "", "", syscall.Errno(status)
	}
	if allocation == nil {
		return "", "", ErrChanged
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(allocation)))
	raw, err := windowsRelativeProfileDescriptor(allocation)
	if err != nil {
		return "", "", err
	}
	owner, err := windowsProfileSID(raw, 4)
	if err != nil {
		return "", "", err
	}
	current := unsafe.Slice((*byte)(unsafe.Pointer(user)), user.Len())
	system := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	if !bytes.Equal(owner, current) && !(ordinary && bytes.Equal(owner, system)) {
		return "", "", errors.New("Windows legacy retirement requires the current user to own the directory")
	}
	dacl, err := windowsProfileACL(raw, 16)
	control := binary.LittleEndian.Uint16(raw[2:4]) &^ 0x8000
	if err != nil || control&4 == 0 || !windowsLegacyDirectoryDACL(dacl, current) {
		return "", "", errors.Join(err, errors.New("Windows legacy directory has an unsupported or untrusted writable DACL"))
	}
	group, err := windowsProfileSID(raw, 8)
	if err != nil {
		return "", "", err
	}
	policy, err := windowsProfileACL(raw, 12)
	if err != nil {
		return "", "", err
	}
	after, err := metadataAttributes(file)
	if err != nil || after != attributes {
		return "", "", errors.Join(ErrChanged, err)
	}
	seal := bytes.NewBufferString("tenetora-windows-legacy-directory-access-v1\x00")
	_ = binary.Write(seal, binary.LittleEndian, control)
	if control&0x4000 != 0 {
		seal.WriteByte(raw[1])
	}
	_ = binary.Write(seal, binary.LittleEndian, attributes)
	for _, part := range [][]byte{owner, group, dacl, policy} {
		_ = binary.Write(seal, binary.LittleEndian, uint32(len(part)))
		seal.Write(part)
	}
	return id.String(), contentDigest(seal.Bytes()), nil
}

func windowsLegacyDirectoryDACL(acl, owner []byte) bool {
	if len(acl) < 8 {
		return false
	}
	// S-1-5-18 (Local System), S-1-5-32-544 (Builtin Administrators).
	system := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	admin := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0}
	const readAndTraverse = 0xa01200a9 // GENERIC_READ/EXECUTE, READ_CONTROL, SYNCHRONIZE, directory read attributes/EA/list/traverse.
	for offset := 8; offset < len(acl); {
		size := int(binary.LittleEndian.Uint16(acl[offset+2 : offset+4]))
		ace := acl[offset : offset+size] // Parsed and bounded by windowsProfileACL.
		if len(ace) < 16 || ace[0] > 1 || ace[8] != 1 || len(ace) != 16+4*int(ace[9]) {
			return false
		}
		principal := ace[8:]
		mask := binary.LittleEndian.Uint32(ace[4:8])
		if ace[0] == 0 && mask & ^uint32(readAndTraverse) != 0 &&
			!bytes.Equal(principal, owner) && !bytes.Equal(principal, system) && !bytes.Equal(principal, admin) {
			return false
		}
		offset += size
	}
	return true
}

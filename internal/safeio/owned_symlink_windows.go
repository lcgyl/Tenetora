//go:build windows

package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsDirectoryLinkFormat = "tenetora-go-owned-directory-symlink-windows-v1"
const windowsDirectoryLinkAnchorFormat = "tenetora-go-directory-symlink-anchor-windows-v1"
const windowsLinkGetReparse = 0x000900A8
const windowsLinkSetReparse = 0x000900A4
const windowsLinkDeleteAccess = 0x00010000
const windowsLinkWriteAttributes = 0x00000100

// FSCTL_SET_REPARSE_POINT requires FILE_WRITE_DATA when the caller does not
// rely on SeRestorePrivilege.  The symbolic-link path enables only the
// caller's existing SeCreateSymbolicLinkPrivilege, so keep the handle access
// explicit and minimal instead of depending on a broader generic right.
const windowsLinkWriteData = 0x00000002

func tokenSymlinkPrivilegeState(token windows.Token, target windows.LUID) (present, enabled bool, returned error) {
	var size uint32
	_ = windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &size)
	if size == 0 {
		return false, false, errors.New("current token privilege list is unavailable")
	}
	buffer := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buffer[0], size, &size); err != nil {
		return false, false, err
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	for _, value := range privileges.AllPrivileges() {
		if value.Luid.LowPart == target.LowPart && value.Luid.HighPart == target.HighPart {
			return true, value.Attributes&windows.SE_PRIVILEGE_ENABLED != 0, nil
		}
	}
	return false, false, nil
}

// enableCreateSymbolicLinkPrivilege enables only a privilege already present
// in the current process token. It does not grant rights, change policy, or
// impersonate another user. The previous token state is restored on return.
func enableCreateSymbolicLinkPrivilege() (func() error, error) {
	var token windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, &token)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString("SeCreateSymbolicLinkPrivilege")
	if err != nil {
		token.Close()
		return nil, err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		token.Close()
		return nil, err
	}
	present, enabled, err := tokenSymlinkPrivilegeState(token, luid)
	if err != nil || !present {
		token.Close()
		return nil, errors.Join(errors.New("SeCreateSymbolicLinkPrivilege is absent from the effective token"), err)
	}
	if enabled {
		return func() error { return token.Close() }, nil
	}
	previous := windows.Tokenprivileges{}
	requested := windows.Tokenprivileges{PrivilegeCount: 1}
	requested.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	var returnLength uint32
	if err := windows.AdjustTokenPrivileges(token, false, &requested, uint32(unsafe.Sizeof(requested)), &previous, &returnLength); err != nil {
		token.Close()
		return nil, err
	}
	if last := windows.GetLastError(); errors.Is(last, syscall.Errno(1300)) { // ERROR_NOT_ALL_ASSIGNED
		token.Close()
		return nil, last
	}
	_, enabled, err = tokenSymlinkPrivilegeState(token, luid)
	if err != nil || !enabled {
		token.Close()
		return nil, errors.Join(errors.New("SeCreateSymbolicLinkPrivilege could not be enabled in the effective token"), err)
	}
	var once sync.Once
	return func() error {
		var restoreErr error
		once.Do(func() {
			if previous.PrivilegeCount != 0 {
				var restoreLength uint32
				restoreErr = windows.AdjustTokenPrivileges(token, false, &previous, uint32(unsafe.Sizeof(previous)), nil, &restoreLength)
				if restoreErr == nil {
					if last := windows.GetLastError(); errors.Is(last, syscall.Errno(1300)) {
						restoreErr = last
					}
				}
			}
			token.Close()
		})
		return restoreErr
	}, nil
}

type windowsDirectoryLinkAnchor struct {
	Format string       `json:"format"`
	Proof  SymlinkProof `json:"proof"`
}
type windowsOwnedLink struct {
	file            *os.File
	identity        windowsIdentity
	target, profile string
	kind            windowsDirectoryLinkKind
}

func (link *windowsOwnedLink) Close() error {
	if link == nil || link.file == nil {
		return nil
	}
	return link.file.Close()
}

// Only this new native directory-symlink path admits its exact reparse tag.
// Generic metadata/input/copy helpers keep rejecting every reparse object.
func windowsDirectoryLinkIdentity(file *os.File) (windowsIdentity, error) {
	return windowsDirectoryLinkIdentityForKind(file, windowsSymbolicDirectoryKind())
}

func windowsDirectoryLinkIdentityForKind(file *os.File, kind windowsDirectoryLinkKind) (windowsIdentity, error) {
	var id windowsIdentity
	if file == nil {
		return id, os.ErrInvalid
	}
	diskKind, err := syscall.GetFileType(syscall.Handle(file.Fd()))
	if err != nil || diskKind != syscall.FILE_TYPE_DISK {
		return id, errors.Join(ErrChanged, err)
	}
	get, err := windowsProc("kernel32.dll", "GetFileInformationByHandleEx")
	if err != nil {
		return id, err
	}
	var attributes struct{ Attributes, Tag uint32 }
	ok, _, callErr := get.Call(file.Fd(), 9, uintptr(unsafe.Pointer(&attributes)), unsafe.Sizeof(attributes))
	runtime.KeepAlive(file)
	if ok == 0 {
		return id, windowsBOOLFailure(callErr)
	}
	if attributes.Attributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != (syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) || attributes.Tag != kind.tag {
		return id, ErrChanged
	}
	ok, _, callErr = get.Call(file.Fd(), 18, uintptr(unsafe.Pointer(&id)), unsafe.Sizeof(id))
	runtime.KeepAlive(file)
	if ok == 0 {
		return windowsIdentity{}, windowsBOOLFailure(callErr)
	}
	if id.Volume == 0 || id.File == [16]byte{} {
		return windowsIdentity{}, ErrChanged
	}
	return id, nil
}

func windowsReadOwnLink(file *os.File) (string, []byte, error) {
	return windowsReadDirectoryLinkKind(file, windowsSymbolicDirectoryKind())
}

func windowsReadDirectoryLinkKind(file *os.File, kind windowsDirectoryLinkKind) (string, []byte, error) {
	raw := make([]byte, maxWindowsLinkReparse)
	var returned uint32
	err := syscall.DeviceIoControl(syscall.Handle(file.Fd()), windowsLinkGetReparse, nil, 0, &raw[0], uint32(len(raw)), &returned, nil)
	runtime.KeepAlive(file)
	if err != nil {
		return "", nil, err
	}
	if returned > uint32(len(raw)) {
		return "", nil, ErrChanged
	}
	raw = raw[:returned]
	var target string
	if kind.junction {
		target, err = windowsDecodeJunctionReparse(raw)
	} else {
		target, err = windowsDecodeOwnLinkReparse(raw)
		if err != nil {
			standardTarget, standardErr := windowsDecodeStandardLinkReparse(raw)
			target, err = standardTarget, standardErr
		}
	}
	return target, raw, err
}
func windowsOwnLinkProfile(file *os.File, id windowsIdentity) (string, string, error) {
	return windowsOwnDirectoryLinkProfile(file, id, windowsSymbolicDirectoryKind())
}

func windowsOwnDirectoryLinkProfile(file *os.File, id windowsIdentity, kind windowsDirectoryLinkKind) (string, string, error) {
	current, err := windowsDirectoryLinkIdentityForKind(file, kind)
	if err != nil || current != id {
		return "", "", errors.Join(ErrChanged, err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return "", "", err
	}
	private, err := windowsPrivateObjectState(syscall.Handle(file.Fd()), 1, user, 0x001f01ff)
	runtime.KeepAlive(file)
	if err != nil {
		return "", "", err
	}
	target, raw, err := windowsReadDirectoryLinkKind(file, kind)
	if err != nil {
		return "", "", err
	}
	var basic struct {
		Creation, Access, Write, Change int64
		Attributes                      uint32
	}
	get, err := windowsProc("kernel32.dll", "GetFileInformationByHandleEx")
	if err != nil {
		return "", "", err
	}
	ok, _, callErr := get.Call(file.Fd(), 0, uintptr(unsafe.Pointer(&basic)), unsafe.Sizeof(basic))
	runtime.KeepAlive(file)
	if ok == 0 {
		return "", "", windowsBOOLFailure(callErr)
	}
	return target, fmt.Sprintf(kind.profilePrefix+"%s/%016x/%s", private, uint64(basic.Creation), contentDigest(raw)), nil
}

// One canonical leaf under an already ordinary pinned directory needs no
// intermediate path parsing. FILE_OPEN_REPARSE_POINT opens that leaf itself;
// unlike the generic opener, this narrow path checks the exact returned tag.
func windowsOpenOwnLinkLeaf(parent *os.File, name string, mutate, denyDelete, security bool) (*os.File, error) {
	text, err := windowsLeaf(name)
	if err != nil {
		return nil, err
	}
	unicode := windowsUnicodeString{Length: uint16((len(text) - 1) * 2), MaximumLength: uint16(len(text) * 2), Buffer: &text[0]}
	attributes := windowsObjectAttributes{RootDirectory: syscall.Handle(parent.Fd()), ObjectName: &unicode, Attributes: 0x40}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	access := uint32(windowsReadAttributes | windowsReadControl | windowsSynchronize)
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	if mutate {
		access |= windowsLinkDeleteAccess
	}
	if security {
		access |= 0x40000 // WRITE_DAC; the owner is already the current user.
	}
	if mutate || denyDelete {
		share = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE
	}
	var handle syscall.Handle
	var ios windowsIOStatus
	open, err := windowsProc("ntdll.dll", "NtCreateFile")
	if err != nil {
		return nil, err
	}
	status, _, _ := open.Call(uintptr(unsafe.Pointer(&handle)), uintptr(access), uintptr(unsafe.Pointer(&attributes)), uintptr(unsafe.Pointer(&ios)), 0, syscall.FILE_ATTRIBUTE_NORMAL, uintptr(share), windowsFileOpen, windowsDirectoryFile|0x20|0x00200000, 0, 0)
	runtime.KeepAlive(parent)
	runtime.KeepAlive(text)
	runtime.KeepAlive(attributes)
	if int32(uint32(status)) < 0 {
		return nil, windowsNTError(status)
	}
	if status == 0x103 || handle == 0 || handle == syscall.InvalidHandle || ios.Information != 1 {
		if handle != 0 && handle != syscall.InvalidHandle {
			syscall.CloseHandle(handle)
		}
		return nil, ErrChanged
	}
	if err := syscall.SetHandleInformation(handle, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		syscall.CloseHandle(handle)
		return nil, err
	}
	file := os.NewFile(uintptr(handle), name)
	if file == nil {
		syscall.CloseHandle(handle)
		return nil, os.ErrInvalid
	}
	return file, nil
}
func windowsSelectOwnLink(parent *os.Root, name string, mutate bool) (*windowsOwnedLink, error) {
	return windowsSelectOwnLinkSharing(parent, name, mutate, false)
}
func windowsSelectOwnLinkSharing(parent *os.Root, name string, mutate, denyDelete bool) (*windowsOwnedLink, error) {
	return windowsSelectDirectoryLinkKind(parent, name, mutate, denyDelete, windowsSymbolicDirectoryKind())
}

func windowsSelectDirectoryLinkKind(parent *os.Root, name string, mutate, denyDelete bool, kind windowsDirectoryLinkKind) (result *windowsOwnedLink, returned error) {
	root, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if result != nil {
				returned = errors.Join(returned, result.Close())
				result = nil
			}
		}
	}()
	file, err := windowsOpenOwnLinkLeaf(root, name, mutate, denyDelete, false)
	if err != nil {
		return nil, err
	}
	id, err := windowsDirectoryLinkIdentityForKind(file, kind)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	target, profile, err := windowsOwnDirectoryLinkProfile(file, id, kind)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return &windowsOwnedLink{file: file, identity: id, target: target, profile: profile, kind: kind}, nil
}

func (s *Store) validWindowsSymlinkProof(p SymlinkProof) error {
	kind, err := windowsDirectoryLinkKindFor(p.Format)
	if err != nil || p.Root != s.Fingerprint() || !nativeProofID(p.ParentID) || !nativeProofID(p.FileID) || !nativeProofID(p.TargetID) || !nativeProofID(p.AnchorFileID) || !strings.HasPrefix(p.NativeProfile, kind.profilePrefix) || p.Target == "" || p.SHA != contentDigest([]byte(p.Target)) {
		return ErrChanged
	}
	for _, name := range []string{p.Path, p.TargetRoot, p.Anchor, p.Temporary, p.PreviousTemporary} {
		if _, err := components(name); err != nil {
			return err
		}
	}
	if path.Dir(p.Path) != path.Dir(p.Anchor) || path.Dir(p.Path) != path.Dir(p.Temporary) || path.Dir(p.Path) != path.Dir(p.PreviousTemporary) || !publicationAnchor.MatchString(path.Base(p.Anchor)) || !publicationTemporary.MatchString(path.Base(p.Temporary)) || p.PreviousTemporary != p.Temporary+"-before" {
		return ErrChanged
	}
	if kind.fixedAlias && !windowsFixedRuntimeAlias(p.Path, p.TargetRoot) {
		return ErrChanged
	}
	if kind.junction {
		if !windowsCanonicalJunctionTarget(p.Target) || p.Target != filepath.Join(s.Path(), filepath.FromSlash(p.TargetRoot)) {
			return ErrChanged
		}
	} else if strings.ContainsAny(p.Target, "\\:\x00\r\n") || path.IsAbs(p.Target) || path.Clean(path.Join(path.Dir(p.Path), p.Target)) != p.TargetRoot {
		return ErrChanged
	}
	return nil
}

func (s *Store) readWindowsLinkAnchor(ctx context.Context, p SymlinkProof) (returned error) {
	if err := s.validWindowsSymlinkProof(p); err != nil {
		return err
	}
	parent, name, err := s.parent(p.Anchor, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	file, id, err := windowsPrivateAtSharing(ctx, parent, name, false, false, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	if id.String() != p.AnchorFileID {
		return ErrChanged
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(raw) > 16384 {
		return errors.Join(ErrChanged, err)
	}
	kind, _ := windowsDirectoryLinkKindFor(p.Format)
	var record windowsDirectoryLinkAnchor
	if strictjson.Decode(raw, &record) != nil || record.Format != kind.anchorFormat || record.Proof != p {
		return ErrChanged
	}
	if _, err := publicationFileIDAt(parent, name, file); err != nil {
		return err
	}
	return ctx.Err()
}
func (s *Store) selectWindowsProofLink(ctx context.Context, p SymlinkProof, relative string, mutate, backing bool) (*os.Root, *windowsOwnedLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := s.readWindowsLinkAnchor(ctx, p); err != nil {
		return nil, nil, err
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return nil, nil, err
	}
	parentID, err := DirectoryIdentity(parent)
	if err != nil || parentID != p.ParentID {
		return nil, nil, errors.Join(ErrChanged, err, parent.Close())
	}
	denyDelete, _ := ctx.Value(windowsPublicLinkReadKey{}).(bool)
	kind, _ := windowsDirectoryLinkKindFor(p.Format)
	selected, err := windowsSelectDirectoryLinkKind(parent, name, mutate, denyDelete, kind)
	if err != nil {
		return nil, nil, errors.Join(err, parent.Close())
	}
	fail := func(err error) (*os.Root, *windowsOwnedLink, error) {
		return nil, nil, errors.Join(err, selected.Close(), parent.Close())
	}
	if selected.identity.String() != p.FileID || selected.target != p.Target || selected.profile != p.NativeProfile {
		return fail(ErrChanged)
	}
	if backing {
		backingName := p.TargetRoot
		if kind.fixedAlias {
			backingName = "."
		}
		metadata, err := s.SelectMetadata(ctx, backingName, MetadataOwnedDirectory)
		if err != nil {
			return fail(err)
		}
		facts, err := metadata.Facts()
		checkErr := metadata.CheckDirectory(ctx, s, backingName)
		checkErr = errors.Join(checkErr, metadata.Close())
		if err != nil || checkErr != nil || facts.NativeID != p.TargetID || !facts.OwnerVerified {
			return fail(errors.Join(ErrChanged, err, checkErr))
		}
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return parent, selected, nil
}

type windowsPublicLinkReadKey struct{}

func (s *Store) checkWindowsSymlinkUngated(ctx context.Context, p SymlinkProof, relative string, backing bool) error {
	parent, selected, err := s.selectWindowsProofLink(ctx, p, relative, false, backing)
	if err != nil {
		return err
	}
	return errors.Join(selected.Close(), parent.Close(), ctx.Err())
}
func (s *Store) checkWindowsSymlinkRead(ctx context.Context, p SymlinkProof, relative string, backing bool) (returned error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.validWindowsSymlinkProof(p); err != nil {
		return err
	}
	parent, name, err := s.parent(p.Path, false)
	if err != nil {
		return err
	}
	defer func() {
		returned = errors.Join(returned, parent.Close())
	}()
	release, err := fixedReadGateIdentity(ctx, parent, name, p.FileID)
	if err != nil {
		return err
	}
	defer func() {
		returned =
			mergeCompletion(returned, release())
	}()

	ctx = context.WithValue(ctx, windowsPublicLinkReadKey{}, true)
	if err := s.checkWindowsSymlinkUngated(ctx, p, relative, backing); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}
func (s *Store) CheckSymlink(ctx context.Context, p SymlinkProof) error {
	kind, err := windowsDirectoryLinkKindFor(p.Format)
	if err != nil || kind.fixedAlias {
		return ErrChanged
	}
	return s.checkWindowsSymlinkRead(ctx, p, p.Path, true)
}
func (s *Store) CheckSymlinkFile(ctx context.Context, p SymlinkProof, relative string) error {
	return s.checkWindowsSymlinkRead(ctx, p, relative, false)
}

func windowsMoveOwnLinkHeld(ctx context.Context, from, to *os.Root, oldname, newname string, selected *windowsOwnedLink) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if selected == nil {
		return ErrChanged
	}
	if _, err := windowsLeaf(oldname); err != nil {
		return err
	}
	text, err := windowsLeaf(newname)
	if err != nil {
		return err
	}
	before, fromID, err := windowsPinnedDirectory(from)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, before.Close()) }()
	after, toID, err := windowsPinnedDirectory(to)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, after.Close()) }()
	if fromID.Volume != selected.identity.Volume || toID.Volume != selected.identity.Volume {
		return ErrChanged
	}
	current, err := windowsSelectDirectoryLinkKind(from, oldname, false, false, selected.kind)
	if err != nil {
		return err
	}
	same := current.identity == selected.identity && current.target == selected.target && current.profile == selected.profile
	closeErr := current.Close()
	if !same || closeErr != nil {
		return errors.Join(ErrChanged, closeErr)
	}
	id, err := windowsDirectoryLinkIdentityForKind(selected.file, selected.kind)
	if err != nil || id != selected.identity {
		return ErrChanged
	}
	value := windowsNameInformation{RootDirectory: syscall.Handle(after.Fd()), FileNameLength: uint32((len(text) - 1) * 2)}
	copy(value.FileName[:], text)
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	var ios windowsIOStatus
	status, _, _ := proc.Call(selected.file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), 10)
	runtime.KeepAlive(before)
	runtime.KeepAlive(after)
	runtime.KeepAlive(selected.file)
	runtime.KeepAlive(value)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if status != 0 || ios.Status != 0 {
		if int32(uint32(ios.Status)) < 0 {
			return windowsNTError(ios.Status)
		}
		return ErrChanged
	}
	applied = true
	moved, err := windowsSelectDirectoryLinkKind(to, newname, false, false, selected.kind)
	if err != nil {
		return err
	}
	same = moved.identity == selected.identity && moved.target == selected.target && moved.profile == selected.profile
	closeErr = moved.Close()
	if !same || closeErr != nil {
		return errors.Join(ErrChanged, closeErr)
	}
	return errors.Join(syncDirectory(from), syncDirectory(to))
}

func windowsCreateOwnDirectoryLink(ctx context.Context, parent *os.Root, name, target string) (*windowsOwnedLink, error) {
	return windowsCreateOwnDirectoryLinkKind(ctx, parent, name, target, windowsSymbolicDirectoryKind())
}

func windowsCreateOwnDirectoryLinkKind(ctx context.Context, parent *os.Root, name, target string, kind windowsDirectoryLinkKind) (result *windowsOwnedLink, returned error) {
	created := false
	defer func() {
		if created {
			returned = markWindowsCreationEffect(returned)
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return nil, err
	}
	var raw []byte
	var err error
	if kind.junction {
		raw, err = windowsEncodeJunctionReparse(target)
	} else {
		raw, err = windowsEncodeOwnLinkReparse(target)
	}
	if err != nil {
		return nil, err
	}
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := selected.file.Close(); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if result != nil {
				returned = errors.Join(returned, result.Close())
				result = nil
			}
		}
	}()
	device, err := windowsQueryNamespaceDevice(selected.file)
	if err != nil {
		return nil, err
	}
	if !windowsNamespaceDeviceSupported(device) {
		return nil, windowsBarrierUnavailable("directory symlinks require the supported local NTFS namespace", nil)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	descriptor, err := windowsPrivateDescriptor(user)
	if err != nil {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	if err := selected.check(ctx); err != nil {
		return nil, err
	}
	// Metadata/DELETE rights refer to this one original object. No token
	// adjustment, impersonation, process elevation or path-based fallback is used.
	access := uint32(windowsReadAttributes | windowsReadControl | windowsLinkWriteAttributes | windowsLinkDeleteAccess)
	if !kind.junction {
		access |= windowsLinkWriteData
	}
	if kind.junction {
		access |= syscall.GENERIC_WRITE | 1
	}
	file, err := windowsOpenLeaf(selected.file, name, access, windowsFileCreate, windowsDirectoryFile, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, descriptor)
	runtime.KeepAlive(descriptor)
	runtime.KeepAlive(user)
	if err != nil {
		return nil, err
	}
	created = true
	fail := func(cause error) (*windowsOwnedLink, error) {
		if file == nil {
			return nil, cause
		}
		return nil, errors.Join(cause, file.Close())
	}
	before, err := windowsHandleIdentity(file, true)
	if err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	restorePrivilege, err := enableCreateSymbolicLinkPrivilege()
	if err != nil {
		return fail(errors.Join(errors.New("SeCreateSymbolicLinkPrivilege is unavailable or not assigned to the current token"), err))
	}
	defer func() { returned = errors.Join(returned, restorePrivilege()) }()
	var reparseWritten uint32
	if err := syscall.DeviceIoControl(syscall.Handle(file.Fd()), windowsLinkSetReparse, &raw[0], uint32(len(raw)), nil, 0, &reparseWritten, nil); err != nil {
		if !kind.junction {
			// FSCTL_SET_REPARSE_POINT needs a privilege that a standard
			// desktop token may not expose even when CreateSymbolicLinkW is
			// allowed. Retire the private ordinary placeholder by its held
			// handle, then create the exact same random leaf through the
			// Windows symlink API and immediately re-open that link by handle.
			discardErr := windowsDiscardCreatedLinkHandle(file, before)
			closeErr := file.Close()
			file = nil
			if discardErr != nil || closeErr != nil {
				return fail(errors.Join(err, discardErr, closeErr))
			}
			fallback, fallbackID, fallbackErr := windowsCreateSymbolicLinkFallback(parent, selected.file, name, target, user)
			if fallbackErr != nil {
				return fail(errors.Join(err, fallbackErr))
			}
			file, before = fallback, fallbackID
		} else {
			// The exclusive new private object was never exposed or authorized. Native
			// disposal acts on that original handle, never on a reselected pathname.
			discardErr := windowsDiscardCreatedLinkHandle(file, before)
			return fail(errors.Join(err, discardErr))
		}
	}
	runtime.KeepAlive(raw)
	runtime.KeepAlive(file)
	id, err := windowsDirectoryLinkIdentityForKind(file, kind)
	if err != nil || id != before {
		return fail(errors.Join(ErrChanged, err))
	}
	if kind.junction {
		if err := windowsFlushNamespace(file); err != nil {
			return fail(err)
		}
	}
	actual, profile, err := windowsOwnDirectoryLinkProfile(file, id, kind)
	if err != nil || actual != target {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	return &windowsOwnedLink{file: file, identity: id, target: target, profile: profile, kind: kind}, nil
}
func windowsDiscardCreatedLinkHandle(file *os.File, expected windowsIdentity) error {
	current, err := windowsHandleIdentity(file, true)
	if err != nil || current != expected {
		return errors.Join(ErrChanged, err)
	}
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	var ios windowsIOStatus
	value := byte(1)
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&value)), 1, 13)
	runtime.KeepAlive(file)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if status == 0x103 {
		return ErrChanged
	}
	return nil
}

// windowsCreateSymbolicLinkFallback uses the Windows symbolic-link API only
// after the handle-based reparse write reports ERROR_PRIVILEGE_NOT_HELD. The
// parent was already selected, pinned, and validated as a private directory;
// the random leaf is opened again with FILE_OPEN_REPARSE_POINT and rechecked
// by identity and DACL before it is returned to the handle-based lifecycle.
// This keeps Developer Mode/standard Windows symlink behavior usable without
// weakening the later ownership and identity checks.
func windowsCreateSymbolicLinkFallback(parent *os.Root, parentFile *os.File, name, target string, user *syscall.SID) (*os.File, windowsIdentity, error) {
	linkPath := filepath.Join(parent.Name(), name)
	linkText, err := syscall.UTF16PtrFromString(linkPath)
	if err != nil {
		return nil, windowsIdentity{}, err
	}
	targetText, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return nil, windowsIdentity{}, err
	}
	err = windows.CreateSymbolicLink(linkText, targetText, 1) // SYMBOLIC_LINK_FLAG_DIRECTORY
	if errors.Is(err, syscall.Errno(1314)) {
		// Windows 10+ Developer Mode permits this explicit unprivileged flag.
		err = windows.CreateSymbolicLink(linkText, targetText, 1|2)
	}
	if err != nil {
		return nil, windowsIdentity{}, err
	}
	// Open with DELETE and WRITE_DAC directly; the owner is already the current
	// user and the protected DACL is applied to this exact reparse handle.
	file, err := windowsOpenOwnLinkLeaf(parentFile, name, true, false, true)
	if err != nil {
		return nil, windowsIdentity{}, errors.Join(errors.New("fallback open standard symlink"), err)
	}
	descriptor, err := windowsPrivateDescriptor(user)
	if err != nil {
		return nil, windowsIdentity{}, errors.Join(errors.New("fallback build private descriptor"), err, file.Close())
	}
	set, err := windowsProc("ntdll.dll", "NtSetSecurityObject")
	if err != nil {
		syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
		return nil, windowsIdentity{}, errors.Join(errors.New("symbolic-link fallback security API"), err, file.Close())
	}
	status, _, _ := set.Call(file.Fd(), uintptr(0x4), uintptr(descriptor))
	syscall.LocalFree(syscall.Handle(uintptr(descriptor)))
	if int32(uint32(status)) < 0 {
		return nil, windowsIdentity{}, errors.Join(errors.New("symbolic-link fallback DACL apply"), windowsNTError(status), file.Close())
	}
	id, err := windowsDirectoryLinkIdentityForKind(file, windowsSymbolicDirectoryKind())
	if err != nil {
		return nil, windowsIdentity{}, errors.Join(errors.New("fallback inspect reparse identity"), err, file.Close())
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return nil, windowsIdentity{}, errors.Join(errors.New("fallback validate private DACL"), err, file.Close())
	}
	return file, id, nil
}
func (s *Store) writeWindowsLinkAnchor(ctx context.Context, parent *os.Root, p *SymlinkProof) (returned error) {
	_, name := splitRelative(p.Anchor)
	file, id, err := windowsCreatePrivateChild(ctx, parent, name, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	p.AnchorFileID = id.String()
	kind, err := windowsDirectoryLinkKindFor(p.Format)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(windowsDirectoryLinkAnchor{Format: kind.anchorFormat, Proof: *p})
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > 16384 {
		return ErrChanged
	}
	n, err := file.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if _, err := publicationFileIDAt(parent, name, file); err != nil {
		return err
	}
	return syncDirectory(parent)
}
func windowsCheckExpectedOwnedDirectory(ctx context.Context, s *Store, name, expected string) (*MetadataVersion, error) {
	if !nativeProofID(expected) {
		return nil, ErrChanged
	}
	metadata, err := s.SelectMetadata(ctx, name, MetadataOwnedDirectory)
	if err != nil {
		return nil, err
	}
	facts, err := metadata.Facts()
	if err != nil || facts.NativeID != expected || !facts.OwnerVerified {
		metadata.Close()
		return nil, errors.Join(ErrChanged, err)
	}
	if err := metadata.CheckDirectory(ctx, s, name); err != nil {
		metadata.Close()
		return nil, err
	}
	return metadata, nil
}
func (s *Store) windowsLinkStep(ctx context.Context, phase string, parent *os.Root, name string) error {
	if s.fixedTransition != nil {
		if err := s.fixedTransition("directory-symlink-"+phase, parent, name); err != nil {
			return err
		}
	}
	return mutationContext(ctx)
}

func (s *Store) PublishDirectorySymlink(ctx context.Context, relative, targetRoot, expectedParentID, expectedTargetID string, previous *SymlinkProof, authorize func(SymlinkProof) error) (result SymlinkProof, returned error) {
	return s.publishWindowsDirectoryLink(ctx, relative, targetRoot, expectedParentID, expectedTargetID, previous, authorize, windowsSymbolicDirectoryKind())
}

func (s *Store) publishWindowsDirectoryLink(ctx context.Context, relative, targetRoot, expectedParentID, expectedTargetID string, previous *SymlinkProof, authorize func(SymlinkProof) error, kind windowsDirectoryLinkKind) (result SymlinkProof, returned error) {
	prepared := false
	defer func() {
		if prepared {
			returned = markWindowsCreationEffect(returned)
		}
	}()
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return result, err
	}
	if authorize == nil {
		return result, ErrChanged
	}
	for _, name := range []string{relative, targetRoot} {
		if _, err := components(name); err != nil {
			return result, err
		}
	}
	parentMetadata, err := windowsCheckExpectedOwnedDirectory(ctx, s, path.Dir(relative), expectedParentID)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parentMetadata.Close()) }()
	backingName := targetRoot
	if kind.fixedAlias {
		if !windowsFixedRuntimeAlias(relative, targetRoot) {
			return result, ErrChanged
		}
		backingName = "."
	}
	targetMetadata, err := windowsCheckExpectedOwnedDirectory(ctx, s, backingName, expectedTargetID)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, targetMetadata.Close()) }()
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	parentID, err := DirectoryIdentity(parent)
	if err != nil || parentID != expectedParentID {
		return result, ErrChanged
	}
	var old *windowsOwnedLink
	if previous != nil {
		if previous.Path != relative {
			return result, ErrChanged
		}
		selectedParent, selected, err := s.selectWindowsProofLink(ctx, *previous, relative, true, true)
		if err != nil {
			return result, err
		}
		if closeErr := selectedParent.Close(); closeErr != nil {
			return result, errors.Join(closeErr, selected.Close())
		}
		old = selected
		defer func() { returned = errors.Join(returned, old.Close()) }()
	} else if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return result, ErrChanged
	}
	text, err := filepath.Rel(filepath.FromSlash(path.Dir(relative)), filepath.FromSlash(targetRoot))
	if err != nil {
		return result, err
	}
	text = filepath.ToSlash(text)
	if kind.junction {
		text = filepath.Join(s.Path(), filepath.FromSlash(targetRoot))
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return result, err
	}
	suffix := hex.EncodeToString(nonce[:])
	temp := ".tenetora-write-" + suffix
	anchor := ".tenetora-init-pub-" + suffix
	created, err := windowsCreateOwnDirectoryLinkKind(ctx, parent, temp, text, kind)
	if err != nil {
		return result, err
	}
	prepared = true
	defer func() { returned = errors.Join(returned, created.Close()) }()
	result = SymlinkProof{Format: kind.format, Root: s.Fingerprint(), Path: relative, Anchor: path.Join(path.Dir(relative), anchor), Temporary: path.Join(path.Dir(relative), temp), PreviousTemporary: path.Join(path.Dir(relative), temp+"-before"), ParentID: parentID, FileID: created.identity.String(), Target: text, TargetRoot: targetRoot, TargetID: expectedTargetID, SHA: contentDigest([]byte(text)), NativeProfile: created.profile}
	if err := s.writeWindowsLinkAnchor(ctx, parent, &result); err != nil {
		return result, err
	}
	if err := s.checkWindowsSymlinkUngated(ctx, result, result.Temporary, false); err != nil {
		return result, err
	}
	if err := authorize(result); err != nil {
		return result, err
	}
	if err := parentMetadata.CheckDirectory(ctx, s, path.Dir(relative)); err != nil {
		return result, err
	}
	if err := targetMetadata.CheckDirectory(ctx, s, backingName); err != nil {
		return result, err
	}
	// The authorizer can yield. Reauthenticate the exact prepared object and
	// its private native profile before creating any gap at the old entry.
	if err := s.checkWindowsSymlinkUngated(ctx, result, result.Temporary, false); err != nil {
		return result, err
	}
	if old != nil {
		if err := s.windowsLinkStep(ctx, "before-old-capture", parent, name); err != nil {
			return result, err
		}
		if err := windowsMoveOwnLinkHeld(ctx, parent, parent, name, temp+"-before", old); err != nil {
			var effect interface{ NamespaceApplied() bool }
			applied = errors.As(err, &effect) && effect.NamespaceApplied()
			return result, err
		}
		applied = true
		if err := s.windowsLinkStep(ctx, "after-old-capture", parent, name); err != nil {
			return result, err
		}
		if err := s.checkWindowsSymlinkUngated(ctx, *previous, result.PreviousTemporary, false); err != nil {
			return result, err
		}
	}
	if err := s.windowsLinkStep(ctx, "before-publication", parent, name); err != nil {
		return result, err
	}
	if err := parentMetadata.CheckDirectory(ctx, s, path.Dir(relative)); err != nil {
		return result, err
	}
	if err := targetMetadata.CheckDirectory(ctx, s, backingName); err != nil {
		return result, err
	}
	if err := windowsMoveOwnLinkHeld(ctx, parent, parent, temp, name, created); err != nil {
		var effect interface{ NamespaceApplied() bool }
		applied = applied || (errors.As(err, &effect) && effect.NamespaceApplied())
		return result, err
	}
	applied = true
	if err := s.windowsLinkStep(ctx, "after-publication", parent, name); err != nil {
		return result, err
	}
	if err := s.checkWindowsSymlinkUngated(ctx, result, result.Path, true); err != nil {
		return result, err
	}
	return result, syncDirectory(parent)
}

func (s *Store) captureWindowsProofLink(ctx context.Context, p SymlinkProof, from, to string, backing bool) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if path.Dir(from) != path.Dir(to) {
		return ErrChanged
	}
	if _, err := components(to); err != nil {
		return err
	}
	parent, selected, err := s.selectWindowsProofLink(ctx, p, from, true, backing)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	_, source := splitRelative(from)
	_, destination := splitRelative(to)
	if err := s.windowsLinkStep(ctx, "before-rollback-capture", parent, source); err != nil {
		return err
	}
	if original, ok := ctx.Value(windowsDirectoryRetirementContextKey{}).(WindowsDirectoryRetirement); ok {
		if err := s.checkWindowsRetirementParents(ctx, original.Path, original.Parents); err != nil {
			return err
		}
	}
	if err := windowsMoveOwnLinkHeld(ctx, parent, parent, source, destination, selected); err != nil {
		var effect interface{ NamespaceApplied() bool }
		applied = errors.As(err, &effect) && effect.NamespaceApplied()
		return err
	}
	applied = true
	if err := s.windowsLinkStep(ctx, "after-rollback-capture", parent, source); err != nil {
		return err
	}
	return nil
}
func (s *Store) CaptureSymlink(ctx context.Context, p SymlinkProof, quarantine string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return s.captureWindowsProofLink(ctx, p, p.Path, quarantine, true)
}
func (s *Store) RestoreCapturedSymlink(ctx context.Context, p SymlinkProof, quarantine string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return s.captureWindowsProofLink(ctx, p, quarantine, p.Path, false)
}
func (s *Store) RestoreSymlink(ctx context.Context, before *SymlinkProof, after SymlinkProof) (returned error) {
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	capture := func(p SymlinkProof, from, to string, backing bool) error {
		err := s.captureWindowsProofLink(ctx, p, from, to, backing)
		var effect interface{ NamespaceApplied() bool }
		applied = applied || err == nil || (errors.As(err, &effect) && effect.NamespaceApplied())
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.validWindowsSymlinkProof(after); err != nil {
		return err
	}
	if before != nil && (before.Path != after.Path || s.validWindowsSymlinkProof(*before) != nil) {
		return ErrChanged
	}
	if before != nil {
		err := s.checkWindowsSymlinkUngated(ctx, *before, before.Path, true)
		if err == nil {
			return s.CleanupSymlink(ctx, after, before)
		}
		if !errors.Is(err, ErrChanged) && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := s.checkWindowsSymlinkUngated(ctx, after, after.Path, false); err == nil {
		if err := capture(after, after.Path, after.Temporary+"-removed", false); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if before != nil {
		// An anchor is metadata, not a second directory-link object. Only the
		// retained original capture can be moved back with its full native ID.
		if err := capture(*before, after.PreviousTemporary, before.Path, false); err != nil {
			return err
		}
	}
	return s.CleanupSymlink(ctx, after, before)
}
func (s *Store) CleanupSymlink(ctx context.Context, after SymlinkProof, before *SymlinkProof) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.readWindowsLinkAnchor(ctx, after); err != nil {
		return err
	}
	for _, name := range []string{after.Temporary, after.Temporary + "-removed"} {
		if _, err := s.EntryMode(ctx, name); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := s.checkWindowsSymlinkUngated(ctx, after, name, false); err != nil {
			return err
		}
	}
	if before != nil {
		if _, err := s.EntryMode(ctx, after.PreviousTemporary); !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return err
			}
			if err := s.checkWindowsSymlinkUngated(ctx, *before, after.PreviousTemporary, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) PublishEmptyDirectory(ctx context.Context, relative, expectedParentID string, authorize func(EmptyDirectoryProof) error) (proof EmptyDirectoryProof, returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return proof, err
	}
	if authorize == nil {
		return proof, ErrChanged
	}
	metadata, err := windowsCheckExpectedOwnedDirectory(ctx, s, path.Dir(relative), expectedParentID)
	if err != nil {
		return proof, err
	}
	defer metadata.Close()
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return proof, err
	}
	defer parent.Close()
	actualParentID, err := DirectoryIdentity(parent)
	if err != nil || actualParentID != expectedParentID {
		return proof, errors.Join(ErrChanged, err)
	}
	if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return proof, ErrChanged
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return proof, err
	}
	temporary := ".tenetora-mode-dir-" + hex.EncodeToString(nonce[:])
	created, id, err := windowsCreatePrivateChild(ctx, parent, temporary, true)
	if err != nil {
		return proof, err
	}
	defer created.Close()
	proof = EmptyDirectoryProof{Path: relative, Temporary: path.Join(path.Dir(relative), temporary), ParentID: expectedParentID, NativeID: id.String()}
	if err := syncDirectory(parent); err != nil {
		return proof, err
	}
	if err := authorize(proof); err != nil {
		return proof, err
	}
	if err := metadata.CheckDirectory(ctx, s, path.Dir(relative)); err != nil {
		return proof, err
	}
	// Reuse the existing typed ordinary-directory namespace primitive; no
	// reparse acceptance is added to this unrelated creation/move protocol.
	if err := platformNamespaceHeld(parent, parent, temporary, name, created, id.String(), false); err != nil {
		return proof, err
	}
	actual, err := s.OpenDirectory(relative)
	if err != nil {
		return proof, err
	}
	actualID, err := DirectoryIdentity(actual)
	_ = actual.Close()
	if err != nil || actualID != proof.NativeID {
		return proof, ErrChanged
	}
	return proof, syncDirectory(parent)
}

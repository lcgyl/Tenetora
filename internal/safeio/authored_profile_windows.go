package safeio

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const windowsAccessSecurityInformation = 0x1f7 // owner/group/DACL and readable access-policy SACL components; not audit SACL.
const windowsCopyFileAttributes = uint32(0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x100 | 0x2000)

var errWindowsAuthoredProfile = errors.New("Windows authored access profile cannot be preserved by this operation")

// Raw descriptors remain process-local. The seal covers canonical security
// components rather than allocation padding, names, or synthetic Go mode bits.
type windowsAccessProfile struct {
	descriptor                     []byte
	owner, group, dacl, policySACL []byte
	control                        uint16
	attributes                     uint32
	seal                           string
}

func (windowsAccessProfile) String() string   { return "Windows access profile (sealed)" }
func (windowsAccessProfile) GoString() string { return "Windows access profile (sealed)" }

type windowsAuthoredProfile struct {
	mu       sync.Mutex
	original *os.File
	id       string
	actor    *syscall.SID
	selected windowsAccessProfile
	closed   bool
}

func (*windowsAuthoredProfile) String() string   { return "Windows authored selection (sealed)" }
func (*windowsAuthoredProfile) GoString() string { return "Windows authored selection (sealed)" }

func windowsReopenProfileHandle(original *os.File, access uint32) (*os.File, error) {
	reopen, err := windowsProc("kernel32.dll", "ReOpenFile")
	if err != nil {
		return nil, err
	}
	h, _, callErr := reopen.Call(original.Fd(), uintptr(access), syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	runtime.KeepAlive(original)
	if h == 0 || syscall.Handle(h) == syscall.InvalidHandle {
		return nil, windowsBOOLFailure(callErr)
	}
	file := os.NewFile(h, "retained-native-access-profile")
	if file == nil {
		syscall.CloseHandle(syscall.Handle(h))
		return nil, os.ErrInvalid
	}
	if err := syscall.SetHandleInformation(syscall.Handle(h), syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// Selection occurs at the first explicit mutation, from the already selected
// InputVersion's live handle. Ordinary readonly opens never request this right.
func selectWindowsAuthoredProfile(original *os.File, expectedID string) (*windowsAuthoredProfile, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	actor, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	id, err := publicationHandleID(original)
	if err != nil || id != expectedID || expectedID == "" {
		return nil, errors.Join(ErrChanged, err)
	}
	file, err := windowsReopenProfileHandle(original, windowsReadControl|windowsReadAttributes)
	if err != nil {
		return nil, errors.Join(errWindowsAuthoredProfile, err)
	}
	p := &windowsAuthoredProfile{original: file, id: id, actor: actor}
	p.selected, err = windowsReadAccessProfile(file, id)
	if err == nil {
		err = p.checkLocked()
	}
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return p, nil
}

func (p *windowsAuthoredProfile) checkLocked() error {
	if p.closed || p.original == nil {
		return os.ErrClosed
	}
	actor, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	equal, err := windowsEqualSID(actor, p.actor)
	if err != nil || !equal {
		return errors.Join(ErrChanged, err)
	}
	current, err := windowsReadAccessProfile(p.original, p.id)
	if err != nil || current.seal != p.selected.seal {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func (p *windowsAuthoredProfile) Check() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return p.checkLocked()
}

func (p *windowsAuthoredProfile) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	return p.original.Close()
}

func (p *windowsAuthoredProfile) Seal() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.selected.seal
}

// The candidate's already-granted metadata handle remains usable even when an
// attempted profile copy changes the DACL. Duplicate only its observation
// rights; no pathname or newly granted authority is used for this selection.
func windowsProfileFromGranted(file *os.File, id string, actor *syscall.SID, expected windowsAccessProfile) (*windowsAuthoredProfile, error) {
	// Failure retains only the selected expectation, never newly observed
	// permissions as publication or deletion authority.
	unverified := &windowsAuthoredProfile{id: id, actor: actor, selected: expected, closed: true}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := windowsCurrentUserSID()
	if err != nil {
		return unverified, err
	}
	equal, err := windowsEqualSID(current, actor)
	if err != nil || !equal {
		return unverified, errors.Join(ErrChanged, err)
	}
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return unverified, err
	}
	var handle syscall.Handle
	if err := syscall.DuplicateHandle(process, syscall.Handle(file.Fd()), process, &handle, windowsReadControl|windowsReadAttributes, false, 0); err != nil {
		return unverified, err
	}
	reader := os.NewFile(uintptr(handle), "retained-created-profile")
	if reader == nil {
		syscall.CloseHandle(handle)
		return unverified, os.ErrInvalid
	}
	p := &windowsAuthoredProfile{original: reader, id: id, actor: actor, selected: expected}
	return p, p.checkLocked()
}

func windowsReadAccessProfile(file *os.File, expectedID string) (windowsAccessProfile, error) {
	var profile windowsAccessProfile
	id, err := publicationHandleID(file)
	if err != nil || id != expectedID {
		return profile, errors.Join(ErrChanged, err)
	}
	var before syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &before); err != nil {
		return profile, err
	}
	if before.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return profile, ErrChanged
	}
	get, err := windowsProc("advapi32.dll", "GetSecurityInfo")
	if err != nil {
		return profile, err
	}
	var allocation unsafe.Pointer
	status, _, _ := get.Call(file.Fd(), 1, windowsAccessSecurityInformation, 0, 0, 0, 0, uintptr(unsafe.Pointer(&allocation)))
	runtime.KeepAlive(file)
	if status != 0 {
		return profile, errors.Join(errWindowsAuthoredProfile, syscall.Errno(status))
	}
	if allocation == nil {
		return profile, errWindowsAuthoredProfile
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(allocation)))
	profile.descriptor, err = windowsRelativeProfileDescriptor(allocation)
	if err != nil {
		return profile, err
	}
	profile.control = binary.LittleEndian.Uint16(profile.descriptor[2:4]) &^ 0x8000
	profile.owner, err = windowsProfileSID(profile.descriptor, 4)
	if err == nil {
		profile.group, err = windowsProfileSID(profile.descriptor, 8)
	}
	if err == nil {
		profile.policySACL, err = windowsProfileACL(profile.descriptor, 12)
	}
	if err == nil {
		profile.dacl, err = windowsProfileACL(profile.descriptor, 16)
	}
	if err != nil || len(profile.owner) == 0 || len(profile.group) == 0 {
		return windowsAccessProfile{}, errors.Join(errWindowsAuthoredProfile, err)
	}
	var after syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &after); err != nil {
		return windowsAccessProfile{}, err
	}
	id, err = publicationHandleID(file)
	if err != nil || id != expectedID || before.FileAttributes != after.FileAttributes {
		return windowsAccessProfile{}, errors.Join(ErrChanged, err)
	}
	profile.attributes = after.FileAttributes
	var seal bytes.Buffer
	seal.WriteString("tenetora-windows-file-access-v1\x00")
	binary.Write(&seal, binary.LittleEndian, profile.control)
	if profile.control&0x4000 != 0 {
		seal.WriteByte(profile.descriptor[1])
	} else {
		seal.WriteByte(0)
	}
	binary.Write(&seal, binary.LittleEndian, profile.attributes)
	for _, part := range [][]byte{profile.owner, profile.group, profile.dacl, profile.policySACL} {
		binary.Write(&seal, binary.LittleEndian, uint32(len(part)))
		seal.Write(part)
	}
	digest := sha256.Sum256(seal.Bytes())
	profile.seal = "windows-file-access-v1-" + hex.EncodeToString(digest[:])
	return profile, nil
}

func windowsRelativeProfileDescriptor(descriptor unsafe.Pointer) ([]byte, error) {
	valid, err := windowsProc("advapi32.dll", "IsValidSecurityDescriptor")
	if err != nil {
		return nil, err
	}
	if ok, _, _ := valid.Call(uintptr(descriptor)); ok == 0 {
		return nil, errWindowsAuthoredProfile
	}
	getControl, err := windowsProc("advapi32.dll", "GetSecurityDescriptorControl")
	if err != nil {
		return nil, err
	}
	var control uint16
	var revision uint32
	if ok, _, callErr := getControl.Call(uintptr(descriptor), uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&revision))); ok == 0 {
		return nil, windowsBOOLFailure(callErr)
	}
	if revision != 1 {
		return nil, errWindowsAuthoredProfile
	}
	getLength, err := windowsProc("advapi32.dll", "GetSecurityDescriptorLength")
	if err != nil {
		return nil, err
	}
	length, _, _ := getLength.Call(uintptr(descriptor))
	if control&0x8000 != 0 {
		if length < 20 || length > 256*1024 {
			return nil, errWindowsAuthoredProfile
		}
		return append([]byte(nil), unsafe.Slice((*byte)(descriptor), int(length))...), nil
	}
	makeRelative, err := windowsProc("advapi32.dll", "MakeSelfRelativeSD")
	if err != nil {
		return nil, err
	}
	var required uint32
	ok, _, callErr := makeRelative.Call(uintptr(descriptor), 0, uintptr(unsafe.Pointer(&required)))
	if ok != 0 || !errors.Is(callErr, syscall.Errno(122)) || required < 20 || required > 256*1024 {
		return nil, errors.Join(errWindowsAuthoredProfile, windowsBOOLFailure(callErr))
	}
	raw := make([]byte, required)
	if ok, _, callErr = makeRelative.Call(uintptr(descriptor), uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&required))); ok == 0 {
		return nil, windowsBOOLFailure(callErr)
	}
	if required < 20 || required > uint32(len(raw)) {
		return nil, errWindowsAuthoredProfile
	}
	return raw[:required], nil
}

func windowsProfileSID(descriptor []byte, field int) ([]byte, error) {
	offset := uint64(binary.LittleEndian.Uint32(descriptor[field : field+4]))
	if offset == 0 {
		return nil, nil
	}
	if offset+8 > uint64(len(descriptor)) {
		return nil, errWindowsAuthoredProfile
	}
	length := uint64(8 + 4*int(descriptor[offset+1]))
	if descriptor[offset] != 1 || length > 68 || offset+length > uint64(len(descriptor)) {
		return nil, errWindowsAuthoredProfile
	}
	return descriptor[offset : offset+length], nil
}

// ACL allocation slack is not security state. Preserve the revision and every
// ordered ACE byte; no allow/deny reordering or SDDL normalization is performed.
func windowsProfileACL(descriptor []byte, field int) ([]byte, error) {
	offset := uint64(binary.LittleEndian.Uint32(descriptor[field : field+4]))
	if offset == 0 {
		return nil, nil
	}
	if offset+8 > uint64(len(descriptor)) {
		return nil, errWindowsAuthoredProfile
	}
	size := uint64(binary.LittleEndian.Uint16(descriptor[offset+2 : offset+4]))
	if size < 8 || offset+size > uint64(len(descriptor)) {
		return nil, errWindowsAuthoredProfile
	}
	count := binary.LittleEndian.Uint16(descriptor[offset+4 : offset+6])
	position := uint64(8)
	for n := uint16(0); n < count; n++ {
		if position+4 > size {
			return nil, errWindowsAuthoredProfile
		}
		length := uint64(binary.LittleEndian.Uint16(descriptor[offset+position+2 : offset+position+4]))
		if length < 4 || length%4 != 0 || position+length > size {
			return nil, errWindowsAuthoredProfile
		}
		position += length
	}
	raw := append([]byte(nil), descriptor[offset:offset+position]...)
	binary.LittleEndian.PutUint16(raw[2:4], uint16(position))
	return raw, nil
}

type windowsProfileCandidate struct {
	mu      sync.Mutex
	file    *os.File
	id      string
	actor   *syscall.SID
	closed  bool
	mutated bool
}

// Caller supplies only this operation's exclusive-created private candidate,
// with the ID captured immediately by its creator. No pathname selects it.
func selectWindowsProfileCandidate(created *os.File, createdID string) (*windowsProfileCandidate, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	actor, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	id, err := publicationHandleID(created)
	if err != nil || id != createdID || createdID == "" {
		return nil, errors.Join(ErrChanged, err)
	}
	if err := windowsValidatePrivate(created, actor); err != nil {
		return nil, err
	}
	file, err := windowsReopenProfileHandle(created, windowsReadControl|windowsReadAttributes|0x40000|0x80000|0x100)
	if err != nil {
		return nil, err
	}
	actual, err := publicationHandleID(file)
	if err != nil || actual != id {
		return nil, errors.Join(ErrChanged, err, file.Close())
	}
	return &windowsProfileCandidate{file: file, id: id, actor: actor}, nil
}

func (c *windowsProfileCandidate) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.file.Close()
}

func (c *windowsProfileCandidate) Apply(original *windowsAuthoredProfile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	original.mu.Lock()
	defer original.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if c.closed || c.id == original.id {
		return ErrChanged
	}
	if err := original.checkLocked(); err != nil {
		return err
	}
	equal, err := windowsEqualSID(c.actor, original.actor)
	if err != nil || !equal {
		return errors.Join(ErrChanged, err)
	}
	if err := windowsValidatePrivate(c.file, c.actor); err != nil {
		return err
	}
	wanted := original.selected
	if wanted.attributes&^windowsCopyFileAttributes != 0 || wanted.attributes&syscall.FILE_ATTRIBUTE_READONLY != 0 || wanted.control&4 == 0 || wanted.dacl == nil {
		return errWindowsAuthoredProfile
	}
	for position := 8; position < len(wanted.policySACL); {
		kind := wanted.policySACL[position]
		if kind != 0x11 && kind != 0x12 { // Mandatory label/resource attrs only; CAP/trust/filter need separate native rights.
			return errWindowsAuthoredProfile
		}
		position += int(binary.LittleEndian.Uint16(wanted.policySACL[position+2 : position+4]))
	}
	before, err := windowsReadAccessProfile(c.file, c.id)
	if err != nil {
		return err
	}
	if wanted.control&0x2a00 != before.control&0x2a00 { // SACL inheritance/protection cannot be silently changed.
		return errWindowsAuthoredProfile
	}
	flags := uint32(4)
	if !bytes.Equal(wanted.owner, before.owner) {
		flags |= 1
	}
	if !bytes.Equal(wanted.group, before.group) {
		flags |= 2
	}
	if !bytes.Equal(wanted.policySACL, before.policySACL) {
		flags |= 0x10 | 0x20
	}
	// Choose once from the ORIGINAL inheritance control, never from an API
	// failure. SetSecurityInfo sets AUTO_INHERITED; NtSetSecurityObject clears
	// it. Neither operation can preserve both original control states alone.
	// The exact post-copy seal below must still match every captured component.
	if wanted.control&0x400 != 0 {
		set, err := windowsProc("advapi32.dll", "SetSecurityInfo")
		if err != nil {
			return err
		}
		if wanted.control&0x1000 != 0 {
			flags |= 0x80000000
		} else {
			flags |= 0x20000000
		}
		pointer := func(part []byte) uintptr {
			if len(part) == 0 {
				return 0
			}
			return uintptr(unsafe.Pointer(&part[0]))
		}
		status, _, _ := set.Call(c.file.Fd(), 1, uintptr(flags), pointer(wanted.owner), pointer(wanted.group), pointer(wanted.dacl), pointer(wanted.policySACL))
		c.mutated = true
		runtime.KeepAlive(wanted)
		if status != 0 {
			return errors.Join(errWindowsAuthoredProfile, syscall.Errno(status))
		}
	} else {
		set, err := windowsProc("ntdll.dll", "NtSetSecurityObject")
		if err != nil {
			return err
		}
		status, _, _ := set.Call(c.file.Fd(), uintptr(flags), uintptr(unsafe.Pointer(&wanted.descriptor[0])))
		c.mutated = true
		runtime.KeepAlive(wanted)
		if int32(uint32(status)) < 0 {
			return errors.Join(errWindowsAuthoredProfile, windowsNTError(status))
		}
		if status != 0 {
			return errors.Join(errWindowsAuthoredProfile, errors.New("native security update did not complete synchronously"))
		}
	}
	setInfo, err := windowsProc("kernel32.dll", "SetFileInformationByHandle")
	if err != nil {
		return err
	}
	var basic struct {
		Creation, Access, Write, Change int64
		Attributes                      uint32
		Padding                         uint32
	}
	basic.Attributes = wanted.attributes
	if ok, _, callErr := setInfo.Call(c.file.Fd(), 0, uintptr(unsafe.Pointer(&basic)), unsafe.Sizeof(basic)); ok == 0 {
		return windowsBOOLFailure(callErr)
	}
	actual, err := windowsReadAccessProfile(c.file, c.id)
	if err != nil || actual.seal != wanted.seal {
		return errors.Join(fmt.Errorf("native profile copy did not preserve exact security state (attributes=%#x/%#x control=%#x/%#x owner=%t group=%t DACL=%t policy=%t): %w", wanted.attributes, actual.attributes, wanted.control, actual.control, bytes.Equal(wanted.owner, actual.owner), bytes.Equal(wanted.group, actual.group), bytes.Equal(wanted.dacl, actual.dacl), bytes.Equal(wanted.policySACL, actual.policySACL), errWindowsAuthoredProfile), err)
	}
	return original.checkLocked()
}

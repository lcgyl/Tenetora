//go:build windows

package safeio

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

type observedWindowsLink struct {
	id                        windowsIdentity
	attributes                uint32
	tag                       uint32
	target, security, wireSHA string
}
type windowsLinkInput struct {
	file *os.File
	fact observedWindowsLink
}

func openObservedWindowsLink(parent *os.Root, name string) (*windowsLinkInput, error) {
	top, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, err
	}
	file, openErr := windowsOpenOwnLinkLeaf(top, name, false, false, false)
	closeErr := top.Close()
	if openErr != nil || closeErr != nil {
		if file != nil {
			closeErr = mergeCompletion(closeErr, file.Close())
		}
		return nil, mergeCompletion(openErr, closeErr)
	}
	fact, err := inspectObservedWindowsLink(file)
	if err != nil {
		return nil, mergeCompletion(err, file.Close())
	}
	return &windowsLinkInput{file, fact}, nil
}
func selectNativeLinkInput(ctx context.Context, parent *os.Root, name string) (nativeLinkInput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return openObservedWindowsLink(parent, name)
}
func inspectObservedWindowsLink(file *os.File) (result observedWindowsLink, err error) {
	raw := make([]byte, maxWindowsLinkReparse)
	var n uint32
	err = syscall.DeviceIoControl(syscall.Handle(file.Fd()), windowsLinkGetReparse, nil, 0, &raw[0], uint32(len(raw)), &n, nil)
	runtime.KeepAlive(file)
	if err != nil {
		return result, err
	}
	if n < 8 || n > uint32(len(raw)) {
		return result, ErrChanged
	}
	raw = raw[:n]
	tag := binary.LittleEndian.Uint32(raw)
	var kind windowsDirectoryLinkKind
	switch tag {
	case windowsSymlinkTag:
		kind, err = windowsDirectoryLinkKindFor(windowsDirectoryLinkFormat)
	case windowsJunctionTag:
		kind, err = windowsDirectoryLinkKindFor(windowsJunctionFormat)
	default:
		return result, ErrChanged
	}
	if err != nil {
		return result, err
	}
	result.id, err = windowsDirectoryLinkIdentityForKind(file, kind)
	if err != nil {
		return result, err
	}
	result.target, err = decodeObservedWindowsDirectoryLink(raw)
	if err != nil {
		return result, err
	}
	result.security, err = windowsSecuritySnapshot(file)
	if err != nil {
		return result, err
	}
	result.attributes, err = metadataAttributes(file)
	if err != nil {
		return result, err
	}
	result.tag, result.wireSHA = tag, contentDigest(raw)
	return result, nil
}
func (v *windowsLinkInput) id() string     { return v.fact.id.String() }
func (v *windowsLinkInput) target() string { return v.fact.target }
func (v *windowsLinkInput) close() error   { return v.file.Close() }
func (v *windowsLinkInput) check(ctx context.Context, parent *os.Root, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := inspectObservedWindowsLink(v.file)
	if err != nil || current != v.fact {
		return mergeCompletion(ErrChanged, err)
	}
	named, err := openObservedWindowsLink(parent, name)
	if err != nil {
		return mergeCompletion(ErrChanged, err)
	}
	matches := named.fact == v.fact
	closeErr := named.close()
	if !matches {
		return mergeCompletion(ErrChanged, closeErr)
	}
	if closeErr != nil {
		return closeErr
	}
	current, err = inspectObservedWindowsLink(v.file)
	if err != nil || current != v.fact {
		return mergeCompletion(ErrChanged, err)
	}
	return ctx.Err()
}

// Observe standard directory link data without accepting it as an owned link
// or granting any authority to follow, clean up or mutate the target.
func decodeObservedWindowsDirectoryLink(raw []byte) (string, error) {
	if len(raw) < 16 || len(raw) > maxWindowsLinkReparse || int(binary.LittleEndian.Uint16(raw[4:6]))+8 != len(raw) || binary.LittleEndian.Uint16(raw[6:8]) != 0 {
		return "", ErrChanged
	}
	tag := binary.LittleEndian.Uint32(raw[:4])
	base, relative := 16, false
	switch tag {
	case windowsSymlinkTag:
		if len(raw) < 20 {
			return "", ErrChanged
		}
		flags := binary.LittleEndian.Uint32(raw[16:20])
		if flags != 0 && flags != windowsSymlinkRelative {
			return "", ErrChanged
		}
		base, relative = 20, flags == windowsSymlinkRelative
	case windowsJunctionTag:
	default:
		return "", ErrChanged
	}
	if tag == windowsSymlinkTag && relative {
		if target, err := windowsDecodeStandardLinkReparse(raw); err == nil {
			return target, nil
		}
	}
	buffer := raw[base:]
	read := func(offset, length uint16, empty bool) (string, error) {
		off, size := int(offset), int(length)
		if off%2 != 0 || size%2 != 0 || off > len(buffer) || size > len(buffer)-off {
			return "", ErrChanged
		}
		if size == 0 {
			if empty {
				return "", nil
			}
			return "", ErrChanged
		}
		return windowsLinkUTF16(buffer[off : off+size])
	}
	target, err := read(binary.LittleEndian.Uint16(raw[8:10]), binary.LittleEndian.Uint16(raw[10:12]), false)
	if err != nil {
		return "", err
	}
	if _, err := read(binary.LittleEndian.Uint16(raw[12:14]), binary.LittleEndian.Uint16(raw[14:16]), true); err != nil {
		return "", err
	}
	if strings.ContainsAny(target, "\x00\r\n") {
		return "", ErrChanged
	}
	if relative {
		if filepath.VolumeName(target) != "" || strings.HasPrefix(target, `\`) || strings.HasPrefix(target, "/") {
			return "", ErrChanged
		}
		return target, nil
	}
	switch {
	case strings.HasPrefix(target, `\??\UNC\`):
		target = `\\` + strings.TrimPrefix(target, `\??\UNC\`)
	case strings.HasPrefix(target, `\??\`):
		target = strings.TrimPrefix(target, `\??\`)
	default:
		return "", ErrChanged
	}
	if !filepath.IsAbs(target) {
		return "", ErrChanged
	}
	return target, nil
}

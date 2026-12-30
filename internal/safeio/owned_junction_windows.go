//go:build windows

package safeio

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
)

const windowsJunctionTag uint32 = 0xA0000003
const windowsJunctionFormat = "tenetora-go-owned-directory-junction-windows-v1"
const windowsJunctionAnchorFormat = "tenetora-go-directory-junction-anchor-windows-v1"

type windowsDirectoryLinkKind struct {
	format, anchorFormat, profilePrefix string
	tag                                 uint32
	junction, fixedAlias                bool
}

func windowsDirectoryLinkKindFor(format string) (windowsDirectoryLinkKind, error) {
	switch format {
	case windowsDirectoryLinkFormat:
		return windowsDirectoryLinkKind{format, windowsDirectoryLinkAnchorFormat, "windows-owned-directory-symlink-profile-v1/", windowsSymlinkTag, false, false}, nil
	case windowsJunctionFormat:
		return windowsDirectoryLinkKind{format, windowsJunctionAnchorFormat, "windows-owned-directory-junction-profile-v1/", windowsJunctionTag, true, false}, nil
	case windowsRuntimeAliasFormat:
		return windowsDirectoryLinkKind{format, windowsRuntimeAliasAnchorFormat, "windows-owned-runtime-junction-alias-profile-v1/", windowsJunctionTag, true, true}, nil
	}
	return windowsDirectoryLinkKind{}, ErrChanged
}
func windowsSymbolicDirectoryKind() windowsDirectoryLinkKind {
	kind, _ := windowsDirectoryLinkKindFor(windowsDirectoryLinkFormat)
	return kind
}

// Junctions contain an absolute native target. Only the canonical target of an
// ordinary, original directory within this selected store is a producer input.
// Directory-link consumers additionally retain TargetID and parent identity.
func windowsCanonicalJunctionTarget(target string) bool {
	volume := filepath.VolumeName(target)
	return len(volume) == 2 && volume[1] == ':' && filepath.IsAbs(target) && filepath.Clean(target) == target && !strings.ContainsAny(target, "\x00\r\n") && !strings.HasPrefix(target, `\\`)
}
func windowsEncodeJunctionReparse(target string) ([]byte, error) {
	if !windowsCanonicalJunctionTarget(target) {
		return nil, ErrChanged
	}
	substitute, err := windowsLinkEncodeUTF16(`\??\` + target)
	if err != nil {
		return nil, err
	}
	printName, err := windowsLinkEncodeUTF16(target)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 16+2*(len(substitute)+len(printName)))
	if len(raw) > maxWindowsLinkReparse {
		return nil, ErrChanged
	}
	binary.LittleEndian.PutUint32(raw, windowsJunctionTag)
	binary.LittleEndian.PutUint16(raw[4:], uint16(len(raw)-8))
	binary.LittleEndian.PutUint16(raw[10:], uint16(2*(len(substitute)-1)))
	binary.LittleEndian.PutUint16(raw[12:], uint16(2*len(substitute)))
	binary.LittleEndian.PutUint16(raw[14:], uint16(2*(len(printName)-1)))
	for i, v := range substitute {
		binary.LittleEndian.PutUint16(raw[16+2*i:], v)
	}
	offset := 16 + 2*len(substitute)
	for i, v := range printName {
		binary.LittleEndian.PutUint16(raw[offset+2*i:], v)
	}
	return raw, nil
}
func windowsDecodeJunctionReparse(raw []byte) (string, error) {
	if len(raw) < 24 || len(raw) > maxWindowsLinkReparse || binary.LittleEndian.Uint32(raw) != windowsJunctionTag || binary.LittleEndian.Uint16(raw[6:]) != 0 || int(binary.LittleEndian.Uint16(raw[4:]))+8 != len(raw) || binary.LittleEndian.Uint16(raw[8:]) != 0 {
		return "", ErrChanged
	}
	substituteLength := int(binary.LittleEndian.Uint16(raw[10:]))
	printOffset := int(binary.LittleEndian.Uint16(raw[12:]))
	printLength := int(binary.LittleEndian.Uint16(raw[14:]))
	if substituteLength < 10 || printLength < 6 || substituteLength%2 != 0 || printLength%2 != 0 || printOffset != substituteLength+2 || 16+printOffset+printLength+2 != len(raw) {
		return "", ErrChanged
	}
	substitute, err := windowsLinkUTF16(raw[16 : 16+substituteLength])
	if err != nil {
		return "", err
	}
	target, err := windowsLinkUTF16(raw[16+printOffset : 16+printOffset+printLength])
	if err != nil {
		return "", err
	}
	if substitute != `\??\`+target {
		return "", ErrChanged
	}
	expected, err := windowsEncodeJunctionReparse(target)
	if err != nil || !bytes.Equal(raw, expected) {
		return "", ErrChanged
	}
	return target, nil
}

// PublishDirectoryJunction uses the same original-object capture and recovery
// contract as directory symlinks, with a distinct format, tag and native
// profile. It never grants generic reparse-following or file-symlink authority.
func (s *Store) PublishDirectoryJunction(ctx context.Context, relative, targetRoot, expectedParentID, expectedTargetID string, previous *SymlinkProof, authorize func(SymlinkProof) error) (SymlinkProof, error) {
	kind, _ := windowsDirectoryLinkKindFor(windowsJunctionFormat)
	return s.publishWindowsDirectoryLink(ctx, relative, targetRoot, expectedParentID, expectedTargetID, previous, authorize, kind)
}

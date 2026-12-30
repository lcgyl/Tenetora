package safeio

import (
	"bytes"
	"encoding/binary"
	"path"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const windowsSymlinkTag uint32 = 0xA000000C
const windowsSymlinkRelative uint32 = 1
const maxWindowsLinkReparse = 16 * 1024

func windowsLinkEncodeUTF16(value string) ([]uint16, error) {
	if strings.ContainsRune(value, 0) || !utf8.ValidString(value) {
		return nil, ErrChanged
	}
	units := utf16.Encode([]rune(value))
	return append(units, 0), nil
}
func windowsLinkUTF16(raw []byte) (string, error) {
	if len(raw)%2 != 0 {
		return "", ErrChanged
	}
	units := make([]uint16, len(raw)/2)
	for n := range units {
		units[n] = binary.LittleEndian.Uint16(raw[n*2:])
	}
	for n := 0; n < len(units); n++ {
		value := units[n]
		if value == 0 {
			return "", ErrChanged
		}
		if utf16.IsSurrogate(rune(value)) {
			if value < 0xD800 || value > 0xDBFF || n+1 >= len(units) || units[n+1] < 0xDC00 || units[n+1] > 0xDFFF {
				return "", ErrChanged
			}
			n++
		}
	}
	value := string(utf16.Decode(units))
	if !utf8.ValidString(value) || value == "" {
		return "", ErrChanged
	}
	return value, nil
}
func windowsDecodeOwnLinkReparse(raw []byte) (string, error) {
	if len(raw) < 20 || len(raw) > maxWindowsLinkReparse || binary.LittleEndian.Uint32(raw) != windowsSymlinkTag || binary.LittleEndian.Uint16(raw[6:]) != 0 {
		return "", ErrChanged
	}
	length := int(binary.LittleEndian.Uint16(raw[4:]))
	if length+8 != len(raw) || length < 12 || binary.LittleEndian.Uint32(raw[16:]) != windowsSymlinkRelative {
		return "", ErrChanged
	}
	substituteOffset := int(binary.LittleEndian.Uint16(raw[8:]))
	substituteLength := int(binary.LittleEndian.Uint16(raw[10:]))
	printOffset := int(binary.LittleEndian.Uint16(raw[12:]))
	printLength := int(binary.LittleEndian.Uint16(raw[14:]))
	// The producer stores one bounded relative UTF-16 string for both names.
	// Other valid Windows links are still foreign to this producer contract.
	if substituteOffset != 0 || printOffset != 0 || substituteLength != printLength || substituteLength != len(raw)-20 {
		return "", ErrChanged
	}
	target, err := windowsLinkUTF16(raw[20:])
	if err != nil {
		return "", err
	}
	if path.IsAbs(target) || strings.HasPrefix(target, `\`) || strings.ContainsAny(target, ":\x00\r\n") {
		return "", ErrChanged
	}
	return strings.ReplaceAll(target, `\`, "/"), nil
}

// windowsDecodeStandardLinkReparse accepts the layout emitted by the native
// Windows CreateSymbolicLinkW API. The producer normally emits its compact
// own layout above; the standard form is used only when FSCTL_SET_REPARSE_POINT
// is unavailable to a desktop token. It must still be a relative link, both
// name fields must decode to the same target, and the bounded UTF-16 payload
// must pass the same path restrictions.
func windowsDecodeStandardLinkReparse(raw []byte) (string, error) {
	if len(raw) < 20 || len(raw) > maxWindowsLinkReparse || binary.LittleEndian.Uint32(raw) != windowsSymlinkTag {
		return "", ErrChanged
	}
	buffer := raw[20:]
	readField := func(offset, size uint16) (string, error) {
		start, end := int(offset), int(offset)+int(size)
		if size == 0 || start%2 != 0 || int(size)%2 != 0 || end > len(buffer) {
			return "", ErrChanged
		}
		value := buffer[start:end]
		for len(value) >= 2 && value[len(value)-1] == 0 && value[len(value)-2] == 0 {
			value = value[:len(value)-2]
		}
		return windowsLinkUTF16(value)
	}
	if printed, err := readField(binary.LittleEndian.Uint16(raw[12:]), binary.LittleEndian.Uint16(raw[14:])); err == nil {
		if !path.IsAbs(printed) && !strings.HasPrefix(printed, "\\") && !strings.ContainsAny(printed, ":\x00\r\n") {
			return strings.ReplaceAll(printed, "\\", "/"), nil
		}
	}
	// Windows builds differ in whether fsutil/GetReparse returns the path
	// buffer beginning at byte 12 or byte 20 for a relative standard link.
	// Try both bounded payload starts, trimming only UTF-16 NUL padding.
	for _, candidate := range [][]byte{raw[20:], raw[12:]} {
		trimNUL := func(value []byte) []byte {
			for len(value) >= 2 && value[len(value)-1] == 0 && value[len(value)-2] == 0 {
				value = value[:len(value)-2]
			}
			return value
		}
		if len(candidate)%2 == 0 && len(candidate) >= 4 {
			left, right := trimNUL(candidate[:len(candidate)/2]), trimNUL(candidate[len(candidate)/2:])
			if len(left) > 0 && bytes.Equal(left, right) {
				candidate = left
			}
		}
		for n := 0; n+1 < len(candidate); n += 2 {
			if candidate[n] == 0 && candidate[n+1] == 0 {
				candidate = candidate[:n]
				break
			}
		}
		for len(candidate) >= 2 && candidate[len(candidate)-1] == 0 && candidate[len(candidate)-2] == 0 {
			candidate = candidate[:len(candidate)-2]
		}
		printed, err := windowsLinkUTF16(candidate)
		if err != nil || path.IsAbs(printed) || strings.HasPrefix(printed, "\\") || strings.ContainsAny(printed, ":\x00\r\n") {
			continue
		}
		return strings.ReplaceAll(printed, "\\", "/"), nil
	}
	// A relative producer target is dot-prefixed (../backing or .tenetora-go).
	// Some Windows builds prepend standard-name fields before the path buffer;
	// locate that bounded UTF-16 dot start and apply the same duplicate/padding
	// normalization.
	for _, offset := range []int{8, 12, 20} {
		if offset >= len(raw) {
			continue
		}
		buffer := raw[offset:]
		for n := 0; n+1 < len(buffer); n += 2 {
			if buffer[n] != '.' || buffer[n+1] != 0 {
				continue
			}
			candidate := buffer[n:]
			for len(candidate) >= 2 && candidate[len(candidate)-1] == 0 && candidate[len(candidate)-2] == 0 {
				candidate = candidate[:len(candidate)-2]
			}
			if len(candidate)%2 == 0 && len(candidate) >= 4 {
				left, right := candidate[:len(candidate)/2], candidate[len(candidate)/2:]
				if bytes.Equal(left, right) {
					candidate = left
				}
			}
			if printed, err := windowsLinkUTF16(candidate); err == nil && !path.IsAbs(printed) && !strings.HasPrefix(printed, "\\") && !strings.ContainsAny(printed, ":\x00\r\n") {
				return strings.ReplaceAll(printed, "\\", "/"), nil
			}
		}
	}
	return "", ErrChanged
}

func windowsEncodeOwnLinkReparse(target string) ([]byte, error) {
	if target == "" || !utf8.ValidString(target) || path.IsAbs(target) || strings.ContainsAny(target, "\\:\x00\r\n") {
		return nil, ErrChanged
	}
	native := strings.ReplaceAll(target, "/", `\`)
	units, err := windowsLinkEncodeUTF16(native)
	if err != nil {
		return nil, err
	}
	units = units[:len(units)-1]
	if len(units) == 0 || 20+2*len(units) > maxWindowsLinkReparse {
		return nil, ErrChanged
	}
	raw := make([]byte, 20+2*len(units))
	binary.LittleEndian.PutUint32(raw, windowsSymlinkTag)
	binary.LittleEndian.PutUint16(raw[4:], uint16(len(raw)-8))
	binary.LittleEndian.PutUint16(raw[10:], uint16(2*len(units)))
	binary.LittleEndian.PutUint16(raw[14:], uint16(2*len(units)))
	binary.LittleEndian.PutUint32(raw[16:], windowsSymlinkRelative)
	for n, value := range units {
		binary.LittleEndian.PutUint16(raw[20+n*2:], value)
	}
	return raw, nil
}

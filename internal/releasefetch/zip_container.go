package releasefetch

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Native archives are a bounded classic ZIP container, not a general archive
// extractor. Paths are exact ASCII inventory keys and never filesystem joins.
// Both directory records and local headers are checked to reject aliases,
// hidden entries and conflicting metadata before any expansion or target write.
func validateContainer(raw []byte, r *zip.Reader, osName string) error {
	bad := func(why string) error { return fmt.Errorf("unsafe native ZIP: %s", why) }
	if len(r.File) < 2 || len(r.File) > 3 {
		return bad("expected manifest and one native executable only")
	}
	name := "bin/tenetora"
	if osName == "windows" {
		name += ".exe"
	}
	seen := map[string]bool{}
	var expanded uint64
	for _, f := range r.File {
		key := strings.ToLower(f.Name)
		if seen[key] {
			return bad("duplicate or case-aliased member")
		}
		seen[key] = true
		if f.Name != "manifest.json" && f.Name != name && f.Name != "bin/" {
			return bad("unexpected or noncanonical member path")
		}
		if f.Flags & ^uint16(0x080e) != 0 {
			return bad("encrypted or unsupported member flags")
		}
		if f.Method != zip.Store && f.Method != zip.Deflate || f.Method == zip.Store && f.Flags&6 != 0 {
			return bad("unsupported member compression method")
		}
		mode := f.Mode()
		limit := uint64(maxBinaryBytes)
		if f.Name == "bin/" {
			if !mode.IsDir() || mode.Type() != fs.ModeDir {
				return bad("directory member has special type")
			}
			limit = 0
		} else if !mode.IsRegular() || mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			return bad("symlink or special member")
		}
		if f.Name == "manifest.json" {
			limit = strictjson.MaxBytes
		}
		if f.UncompressedSize64 > limit || f.CompressedSize64 > uint64(MaxArchiveBytes) {
			return bad("member exceeds declared size bound")
		}
		expanded += f.UncompressedSize64
		if expanded > uint64(maxBinaryBytes)+strictjson.MaxBytes {
			return bad("total declared expansion exceeds bound")
		}
		if err := validateExtra(f.Extra); err != nil {
			return err
		}
	}
	if !seen["manifest.json"] || !seen[name] {
		return bad("native file inventory is incomplete")
	}
	// A bounded archive never requires ZIP64 or split-disk encodings. Footer
	// bounds also reject appended data, while the span check rejects prefixes.
	foot, central, count, err := zipFooter(raw)
	if err != nil {
		return err
	}
	if count != len(r.File) {
		return bad("central entry count disagreement")
	}
	u16 := func(offset int) uint16 { return binary.LittleEndian.Uint16(raw[offset : offset+2]) }
	u32 := func(offset int) uint64 { return uint64(binary.LittleEndian.Uint32(raw[offset : offset+4])) }
	type span struct{ start, end uint64 }
	spans := []span{}
	pos := central
	for _, file := range r.File {
		if pos+46 > uint64(foot) || !bytes.Equal(raw[pos:pos+4], []byte{'P', 'K', 1, 2}) {
			return bad("invalid central record")
		}
		p := int(pos)
		n, x, c := int(u16(p+28)), int(u16(p+30)), int(u16(p+32))
		next := pos + 46 + uint64(n+x+c)
		if next > uint64(foot) || string(raw[pos+46:pos+46+uint64(n)]) != file.Name || u16(p+34) != 0 {
			return bad("central record/name disagreement")
		}
		if u32(p+20) != file.CompressedSize64 || u32(p+24) != file.UncompressedSize64 {
			return bad("ZIP64 or inconsistent central sizes")
		}
		start := u32(p + 42)
		if start+30 > central || !bytes.Equal(raw[start:start+4], []byte{'P', 'K', 3, 4}) {
			return bad("invalid local header offset")
		}
		local := int(start)
		ln, lx := int(u16(local+26)), int(u16(local+28))
		data := start + 30 + uint64(ln+lx)
		end := data + file.CompressedSize64
		if data > central || end > central || string(raw[start+30:start+30+uint64(ln)]) != file.Name || u16(local+6) != file.Flags || u16(local+8) != file.Method {
			return bad("local and central header disagreement")
		}
		if err := validateExtra(raw[start+30+uint64(ln) : data]); err != nil {
			return err
		}
		actual, err := file.DataOffset()
		if err != nil || actual != int64(data) {
			return bad("member data offset disagreement")
		}
		crc, compressed, uncompressed := u32(local+14), u32(local+18), u32(local+22)
		if file.Flags&8 == 0 {
			if crc != uint64(file.CRC32) || compressed != file.CompressedSize64 || uncompressed != file.UncompressedSize64 {
				return bad("local size/checksum disagreement")
			}
		} else {
			if crc != 0 && crc != uint64(file.CRC32) || compressed != 0 && compressed != file.CompressedSize64 || uncompressed != 0 && uncompressed != file.UncompressedSize64 {
				return bad("local descriptor metadata disagreement")
			}
			if end+4 <= central && bytes.Equal(raw[end:end+4], []byte{'P', 'K', 7, 8}) {
				end += 4
			}
			if end+12 > central {
				return bad("missing bounded data descriptor")
			}
			d := int(end)
			if u32(d) != uint64(file.CRC32) || u32(d+4) != file.CompressedSize64 || u32(d+8) != file.UncompressedSize64 {
				return bad("data descriptor disagreement")
			}
			end += 12
		}
		spans = append(spans, span{start, end})
		pos = next
	}
	if pos != uint64(foot) {
		return bad("unexpected central-directory record")
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	end := uint64(0)
	for _, s := range spans {
		if s.start != end || s.end < s.start {
			return bad("overlapping, hidden or prefixed local records")
		}
		end = s.end
	}
	if end != central {
		return bad("unaccounted local archive bytes")
	}
	return nil
}

func validateExtra(raw []byte) error {
	for len(raw) > 0 {
		if len(raw) < 4 {
			return errors.New("unsafe native ZIP: truncated extra metadata")
		}
		kind, n := binary.LittleEndian.Uint16(raw[:2]), int(binary.LittleEndian.Uint16(raw[2:4]))
		if len(raw) < 4+n || kind == 1 || kind == 0x9901 {
			return errors.New("unsafe native ZIP: ZIP64, encryption or invalid extra metadata")
		}
		raw = raw[4+n:]
	}
	return nil
}

// Check the small footer before archive/zip can allocate its file inventory.
func zipFooter(raw []byte) (foot int, central uint64, count int, err error) {
	bad := func(why string) (int, uint64, int, error) { return 0, 0, 0, fmt.Errorf("unsafe native ZIP: %s", why) }
	foot = -1
	for i := len(raw) - 22; i >= 0 && i >= len(raw)-22-65535; i-- {
		if bytes.Equal(raw[i:i+4], []byte{'P', 'K', 5, 6}) && i+22+int(binary.LittleEndian.Uint16(raw[i+20:i+22])) == len(raw) {
			foot = i
			break
		}
	}
	if foot < 0 {
		return bad("missing exact ZIP footer")
	}
	u16 := func(offset int) uint16 { return binary.LittleEndian.Uint16(raw[offset : offset+2]) }
	u32 := func(offset int) uint64 { return uint64(binary.LittleEndian.Uint32(raw[offset : offset+4])) }
	count = int(u16(foot + 10))
	if count < 2 || count > 3 || u16(foot+4) != 0 || u16(foot+6) != 0 || int(u16(foot+8)) != count {
		return bad("split-disk/ZIP64 or invalid entry count")
	}
	central = u32(foot + 16)
	if central+u32(foot+12) != uint64(foot) {
		return bad("central-directory boundary mismatch")
	}
	return foot, central, count, nil
}

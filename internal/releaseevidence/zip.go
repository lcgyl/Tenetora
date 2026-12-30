package releaseevidence

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
)

const maxZipEntries = 10000
const maxDirectoryBytes = int64(16 * 1024 * 1024)
const endSignature = 0x06054b50
const directorySignature = 0x02014b50

type contextReaderAt struct {
	ctx    context.Context
	source io.ReaderAt
}

func (r contextReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.source.ReadAt(p, offset)
	if cancel := r.ctx.Err(); cancel != nil {
		return n, cancel
	}
	return n, err
}
func readAt(ctx context.Context, reader io.ReaderAt, offset, size, total int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if offset < 0 || size < 0 || size > 65557 || offset > total || size > total-offset {
		return nil, errors.New("ZIP record is outside artifact bounds")
	}
	raw := make([]byte, int(size))
	if _, err := reader.ReadAt(raw, offset); err != nil {
		return nil, err
	}
	return raw, ctx.Err()
}

// preflightZIP bounds entry work before archive/zip allocates directory objects.
// It walks actual central records too: an underreported EOCD count cannot hide
// a large directory. Archive/zip remains the CRC/compression/format reader.
func preflightZIP(ctx context.Context, reader io.ReaderAt, size int64) error {
	if size < 22 || size > MaxArtifactBytes {
		return errors.New("release ZIP size is invalid")
	}
	tailSize := int64(65557)
	if size < tailSize {
		tailSize = size
	}
	tail, err := readAt(ctx, reader, size-tailSize, tailSize, size)
	if err != nil {
		return err
	}
	position := -1
	for i := len(tail) - 22; i >= 0; i-- {
		// Select the same last complete EOCD candidate as archive/zip. A
		// candidate inside a comment cannot be skipped in favor of an earlier
		// clean-looking EOCD; unsupported trailing bytes fail explicitly.
		if binary.LittleEndian.Uint32(tail[i:i+4]) == endSignature && i+22+int(binary.LittleEndian.Uint16(tail[i+20:i+22])) <= len(tail) {
			position = i
			break
		}
	}
	if position < 0 {
		return errors.New("release ZIP end record is missing")
	}
	if position+22+int(binary.LittleEndian.Uint16(tail[position+20:position+22])) != len(tail) {
		return errors.New("release ZIP trailing or ambiguous end records are unsupported")
	}
	end := tail[position:]
	endOffset := size - tailSize + int64(position)
	directoryEnd := endOffset
	if binary.LittleEndian.Uint16(end[4:6]) != 0 || binary.LittleEndian.Uint16(end[6:8]) != 0 {
		return errors.New("multi-volume release ZIP is unsupported")
	}
	onDisk, total := uint64(binary.LittleEndian.Uint16(end[8:10])), uint64(binary.LittleEndian.Uint16(end[10:12]))
	dirSize, dirOffset := uint64(binary.LittleEndian.Uint32(end[12:16])), uint64(binary.LittleEndian.Uint32(end[16:20]))
	if total == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		locator, err := readAt(ctx, reader, endOffset-20, 20, size)
		if err != nil || binary.LittleEndian.Uint32(locator[:4]) != 0x07064b50 || binary.LittleEndian.Uint32(locator[4:8]) != 0 || binary.LittleEndian.Uint32(locator[16:20]) != 1 {
			return errors.New("ZIP64 locator is invalid")
		}
		offset := binary.LittleEndian.Uint64(locator[8:16])
		if offset > uint64(size) {
			return errors.New("ZIP64 record offset is invalid")
		}
		directoryEnd = int64(offset)
		record, err := readAt(ctx, reader, int64(offset), 56, size)
		if err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(record[:4]) != 0x06064b50 || binary.LittleEndian.Uint64(record[4:12]) < 44 || binary.LittleEndian.Uint32(record[16:20]) != 0 || binary.LittleEndian.Uint32(record[20:24]) != 0 {
			return errors.New("ZIP64 end record is invalid")
		}
		onDisk, total = binary.LittleEndian.Uint64(record[24:32]), binary.LittleEndian.Uint64(record[32:40])
		dirSize, dirOffset = binary.LittleEndian.Uint64(record[40:48]), binary.LittleEndian.Uint64(record[48:56])
	}
	if total == 0 || total > maxZipEntries || onDisk != total || dirSize > uint64(maxDirectoryBytes) || dirOffset > uint64(size) || dirSize > uint64(size)-dirOffset || dirOffset+dirSize != uint64(directoryEnd) {
		return errors.New("release ZIP directory count/bytes/range exceeds limit")
	}
	offset, finish, count := int64(dirOffset), int64(dirOffset+dirSize), uint64(0)
	for offset < finish {
		header, err := readAt(ctx, reader, offset, 46, size)
		if err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(header[:4]) != directorySignature {
			return errors.New("release ZIP directory record is invalid")
		}
		count++
		if count > maxZipEntries {
			return errors.New("release ZIP entry count exceeds limit")
		}
		nameLen, extraLen, commentLen := int64(binary.LittleEndian.Uint16(header[28:30])), int64(binary.LittleEndian.Uint16(header[30:32])), int64(binary.LittleEndian.Uint16(header[32:34]))
		length := int64(46) + nameLen + extraLen + commentLen
		if nameLen == 0 || nameLen > 4096 || length > finish-offset {
			return errors.New("release ZIP directory name/record exceeds limit")
		}
		offset += length
	}
	if offset != finish || count != total {
		return errors.New("release ZIP directory count does not match actual records")
	}
	return ctx.Err()
}

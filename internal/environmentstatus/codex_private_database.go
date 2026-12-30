package environmentstatus

import "encoding/binary"

// codexPrivateEmptyDatabase is an empty one-page SQLite format-3 database in
// WAL mode (https://sqlite.org/fileformat.html). It contains no application
// tables, account state, approvals or history. The SDK initializes its own
// schema in the same precreated objects; no SQLite driver is linked into Go.
func codexPrivateEmptyDatabase() []byte {
	raw := make([]byte, 4096)
	copy(raw, "SQLite format 3\x00")
	binary.BigEndian.PutUint16(raw[16:18], 4096)
	raw[18], raw[19] = 2, 2
	raw[21], raw[22], raw[23] = 64, 32, 32
	binary.BigEndian.PutUint32(raw[24:28], 1) // change counter
	binary.BigEndian.PutUint32(raw[28:32], 1) // one database page
	binary.BigEndian.PutUint32(raw[92:96], 1) // version-valid-for counter
	binary.BigEndian.PutUint32(raw[96:100], 3037000)
	raw[100] = 13 // empty sqlite_schema table leaf
	binary.BigEndian.PutUint16(raw[105:107], 4096)
	return raw
}

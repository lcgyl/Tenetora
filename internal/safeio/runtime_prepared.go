package safeio

import (
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// PrivateRuntimePreparedPath is a fixed native-publication control record. It
// attests only completed pre-activation file barriers, never the final parent
// barrier, executable trust, or an activation/upgrade transaction.
const PrivateRuntimePreparedPath = "runtime-prepared.json"

const privateRuntimePreparedFormat = "tenetora-windows-runtime-prepared-v1"

var privateRuntimeNativeID = lazypattern.New(`^windows-v1-[0-9a-f]{16}-[0-9a-f]{32}$`)

type runtimePreparedNode struct {
	Path       string `json:"path"`
	ID         string `json:"id"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	WriteTime  int64  `json:"write_time"`
	ChangeTime int64  `json:"change_time"`
	Attributes uint32 `json:"attributes"`
}

type runtimePrepared struct {
	Format   string                `json:"format"`
	ParentID string                `json:"parent_id"`
	Nodes    []runtimePreparedNode `json:"nodes"`
}

// Validation is deliberately independent of platform I/O. The caller supplies
// the original selected native states after actual barriers; neither this
// decoder nor an image checksum can manufacture those observed facts.
func decodeRuntimePrepared(raw []byte, parentID string, selected []runtimePreparedNode) error {
	var proof runtimePrepared
	if len(raw) > 16384 || strictjson.DecodeFields(raw, &proof, "format", "parent_id", "nodes") != nil || proof.Format != privateRuntimePreparedFormat || proof.ParentID != parentID || !privateRuntimeNativeID.MatchString(parentID) || len(proof.Nodes) != 9 || len(selected) != 9 {
		return errors.New("runtime prepared durability record is missing, malformed or belongs to another parent")
	}
	var fields struct {
		Nodes []json.RawMessage `json:"nodes"`
	}
	if json.Unmarshal(raw, &fields) != nil || len(fields.Nodes) != len(proof.Nodes) {
		return ErrChanged
	}
	for index, node := range proof.Nodes {
		var exact runtimePreparedNode
		if strictjson.DecodeFields(fields.Nodes[index], &exact, "path", "id", "sha256", "size", "write_time", "change_time", "attributes") != nil {
			return ErrChanged
		}
		// The ordered fixed tree and all file versions come from the selected
		// current tree, not arbitrary paths/IDs supplied by the record.
		if !privateRuntimeNativeID.MatchString(node.ID) || node != selected[index] {
			return ErrChanged
		}
	}
	return nil
}

func encodeRuntimePrepared(parentID string, selected []runtimePreparedNode) ([]byte, error) {
	raw, err := json.Marshal(runtimePrepared{privateRuntimePreparedFormat, parentID, selected})
	if err != nil {
		return nil, err
	}
	if err := decodeRuntimePrepared(raw, parentID, selected); err != nil {
		return nil, err
	}
	return raw, nil
}

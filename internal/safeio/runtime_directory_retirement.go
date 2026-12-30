package safeio

// WindowsDirectoryRetirement binds one retained directory entry to its
// original publication and an exclusive sibling capture. It never owns the
// directory tree reached through that entry.
type WindowsDirectoryRetirement struct {
	Proof    SymlinkProof              `json:"proof"`
	Path     string                    `json:"path"`
	Captured string                    `json:"captured"`
	Parents  []WindowsRetirementParent `json:"parents"`
}

type WindowsRetirementParent struct {
	Path     string `json:"path"`
	ID       string `json:"id"`
	Security string `json:"security"`
}

// WindowsRetirementFile preserves the actual original selection. Namespace
// changes may alter ChangeTime/link count, but never its identity, creation,
// write time, bytes, attributes, private descriptor or original parent chain.
type WindowsRetirementFile struct {
	Path           string                    `json:"path"`
	ID             string                    `json:"id"`
	SHA256         string                    `json:"sha256"`
	Security       string                    `json:"security"`
	Size           int64                     `json:"size"`
	Creation       int64                     `json:"creation"`
	Write          int64                     `json:"write"`
	Change         int64                     `json:"change"`
	OriginalChange int64                     `json:"original_change"`
	OriginalLinks  uint32                    `json:"original_links"`
	NativeStep     uint32                    `json:"native_step"`
	Attributes     uint32                    `json:"attributes"`
	Links          uint32                    `json:"links"`
	Parents        []WindowsRetirementParent `json:"parents"`
}

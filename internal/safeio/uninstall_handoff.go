package safeio

import (
	"context"
	"encoding/json"
)

// WindowsImageSourceFacts describes the retained backing file of the actual
// running main image. It does not grant ownership of an installation.
type WindowsImageSourceFacts struct {
	ID             string `json:"id"`
	SHA256         string `json:"sha256"`
	Security       string `json:"security"`
	ParentID       string `json:"parent_id"`
	ParentSecurity string `json:"parent_security"`
	Creation       int64  `json:"creation"`
	Write          int64  `json:"write"`
	Change         int64  `json:"change"`
	Size           int64  `json:"size"`
	Attributes     uint32 `json:"attributes"`
	Links          uint32 `json:"links"`
}

type WindowsUninstallProcess struct {
	PID     uint32 `json:"pid"`
	Created uint64 `json:"created"`
}

type WindowsUninstallPublication struct {
	Format      string                  `json:"format"`
	Home        string                  `json:"home"`
	ParentRoot  string                  `json:"parent_root"`
	Parent      WindowsUninstallProcess `json:"parent"`
	Source      WindowsImageSourceFacts `json:"source"`
	Worker      WindowsRetirementFile   `json:"worker"`
	Packet      WindowsRetirementFile   `json:"packet"`
	OwnerSHA256 string                  `json:"owner_sha256"`
	Budget      json.RawMessage         `json:"budget"`
}

type WindowsUninstallAuthority struct {
	Reference json.RawMessage
	Issue     func(context.Context, WindowsUninstallPublication) error
	Verify    func(context.Context, json.RawMessage, WindowsUninstallPublication, bool) error
	Claim     func(context.Context, WindowsUninstallPublication, WindowsUninstallProcess) error
	Settle    func(context.Context, json.RawMessage, WindowsUninstallPublication, WindowsUninstallWait) error
}

type WindowsUninstallStart struct {
	WorkerCreated bool                        `json:"worker_created"`
	PacketCreated bool                        `json:"packet_created"`
	MaybeCreated  bool                        `json:"maybe_created"`
	Issued        bool                        `json:"issued"`
	Started       bool                        `json:"started"`
	Ready         bool                        `json:"ready"`
	Child         WindowsUninstallProcess     `json:"child"`
	Publication   WindowsUninstallPublication `json:"publication"`
}

type WindowsUninstallWait struct {
	SpentNS      int64  `json:"spent_ns"`
	ParentExited bool   `json:"parent_exited"`
	Completed    bool   `json:"completed"`
	Failure      string `json:"failure,omitempty"`
}

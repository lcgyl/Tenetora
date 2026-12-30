package verification

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"

	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// These exact schemas are shared by the observed executor and claim reader.
// A nil scalar must not become a zero-valued successful exit code.
type StartEvent struct {
	RunID   string   `json:"run_id"`
	Command string   `json:"command_sha256"`
	Scope   []string `json:"scope"`
	Source  string   `json:"source_snapshot_sha256"`
}

type ExecutionEvent struct {
	RunID   string   `json:"run_id"`
	Receipt string   `json:"receipt_sha256"`
	Status  string   `json:"status"`
	Exit    int      `json:"exit_code"`
	Scope   []string `json:"scope"`
}

var eventRunID = lazypattern.New(`^vrg-[0-9a-f]{32}$`)
var eventDigest = lazypattern.New(`^[0-9a-f]{64}$`)

// Scope is required even for root execution ([]). Scope-free older Go
// development events cannot silently acquire new scoped execution authority.
func canonicalEventScope(scopes []string) bool {
	if scopes == nil {
		return false
	}
	normalized, err := source.NormalizeContentScope(scopes)
	raw, _ := json.Marshal(scopes)
	canonical, _ := json.Marshal(normalized)
	return err == nil && bytes.Equal(raw, canonical)
}

func DecodeStartEvent(raw []byte) (StartEvent, error) {
	var value StartEvent
	if err := strictjson.DecodeFields(raw, &value, "run_id", "command_sha256", "scope", "source_snapshot_sha256"); err != nil {
		return value, err
	}
	if !eventRunID.MatchString(value.RunID) || !eventDigest.MatchString(value.Command) || !eventDigest.MatchString(value.Source) || !canonicalEventScope(value.Scope) {
		return value, errors.New("invalid observed start metadata")
	}
	return value, nil
}

func DecodeExecutionEvent(raw []byte) (ExecutionEvent, error) {
	var value ExecutionEvent
	if err := strictjson.DecodeFields(raw, &value, "run_id", "receipt_sha256", "status", "exit_code", "scope"); err != nil {
		return value, err
	}
	if !eventRunID.MatchString(value.RunID) || !eventDigest.MatchString(value.Receipt) || !canonicalEventScope(value.Scope) || value.Status != "passed" && value.Status != "failed" || value.Status == "passed" && value.Exit != 0 {
		return value, errors.New("invalid observed result metadata")
	}
	return value, nil
}

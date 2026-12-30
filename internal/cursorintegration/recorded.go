package cursorintegration

import (
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// ValidateRecordedHooks validates only the named schema and selected runtime
// locator. Its caller must authenticate the immutable intent/terminal before
// treating recorded policy values as ownership or recovery authority.
func ValidateRecordedHooks(raw []byte, home, osName string) error {
	recorded, err := decodeRecordedManagedConfig(raw)
	if err != nil {
		return err
	}
	prefix, err := targetCommand(home, osName)
	if err != nil {
		return err
	}
	for _, d := range recorded.definitions {
		if d.Command != prefix+" hook "+d.Mode+" --platform cursor" {
			return errors.New("recorded Cursor projection uses another runtime locator")
		}
	}
	return nil
}
func decodeRecordedManagedConfig(raw []byte) (*managedConfig, error) {
	doc, err := decodeMergeConfig(raw, false)
	if err != nil || len(doc.fields) != 2 || !integerEquals(doc.fields["version"], 1) || len(doc.hooks) != 3 {
		return nil, errors.New("invalid recorded Cursor projection")
	}
	out := &managedConfig{entries: map[string]json.RawMessage{}}
	for _, pair := range [][2]string{{"sessionStart", "session-start"}, {"beforeShellExecution", "pre-tool-commit"}, {"stop", "stop"}} {
		entries := doc.hooks[pair[0]]
		if len(entries) != 1 {
			return nil, errors.New("invalid recorded Cursor event inventory")
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(entries[0], &fields) != nil {
			return nil, errors.New("invalid recorded Cursor entry")
		}
		count := 3
		if pair[0] == "stop" {
			count = 4
		}
		if len(fields) != count {
			return nil, errors.New("invalid recorded Cursor entry fields")
		}
		command, ok := configString(fields, "command")
		var timeout int
		var closed *bool
		if !ok || command == "" || strictjson.Decode(fields["timeout"], &timeout) != nil || timeout < 1 || timeout > 86400 || strictjson.Decode(fields["failClosed"], &closed) != nil || closed == nil {
			return nil, errors.New("invalid recorded Cursor command policy")
		}
		d := Definition{Event: pair[0], Mode: pair[1], Command: command, Timeout: timeout, FailClosed: *closed}
		if pair[0] == "stop" {
			var limit int
			if strictjson.Decode(fields["loop_limit"], &limit) != nil || limit < 0 || limit > 1000 {
				return nil, errors.New("invalid recorded Cursor loop bound")
			}
			d.LoopLimit = &limit
		}
		out.entries[pair[0]] = entries[0]
		out.definitions = append(out.definitions, d)
	}
	return out, nil
}

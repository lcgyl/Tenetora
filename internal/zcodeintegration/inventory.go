package zcodeintegration

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

type Inventory struct {
	Canonical, Complete, Partial bool
	Declared, Supported          int
	Unsupported                  []string
	Reason                       string
}

func metadataString(fields map[string]json.RawMessage, key string) string {
	var value string
	_ = json.Unmarshal(fields[key], &value)
	return value
}

// AssessInventory observes the SDK declarations, not callback execution or
// approval. The existing0.17.1 omission is exactly the two subagent events;
// missing any other declared process definition is not that known limitation.
func AssessInventory(entry map[string]json.RawMessage, expected []Definition, root string) Inventory {
	value := Inventory{Declared: len(expected), Unsupported: []string{}, Reason: "incomplete-hook-inventory"}
	if len(expected) != 8 {
		return value
	}
	var details []map[string]json.RawMessage
	if json.Unmarshal(entry["hookDetails"], &details) != nil || details == nil || len(details) > 64 {
		return value
	}
	unsupported := map[string]bool{}
	var diagnostics []map[string]json.RawMessage
	if raw, present := entry["diagnostics"]; present {
		if json.Unmarshal(raw, &diagnostics) != nil {
			return value
		}
		for _, diagnostic := range diagnostics {
			if metadataString(diagnostic, "severity") == "error" {
				value.Reason = "sdk-error-diagnostic"
				return value
			}
			if metadataString(diagnostic, "code") == "plugin_hook_unsupported_event" {
				const prefix = "Plugin hook event is not supported by this ZCode runtime: "
				message := metadataString(diagnostic, "message")
				if strings.HasPrefix(message, prefix) {
					unsupported[strings.TrimPrefix(message, prefix)] = true
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, row := range details {
		var args []string
		if json.Unmarshal(row["args"], &args) != nil || len(args) < 2 {
			return value
		}
		key := metadataString(row, "event") + "/" + args[1]
		if seen[key] {
			value.Reason = "duplicate-hook-definition"
			return value
		}
		var definition *Definition
		for i := range expected {
			if expected[i].Event+"/"+expected[i].Mode == key {
				definition = &expected[i]
			}
		}
		var timeout int
		var runnable bool
		if definition == nil || metadataString(row, "type") != "process" || metadataString(row, "command") != definition.Command || !reflect.DeepEqual(args, definition.Args) || json.Unmarshal(row["timeoutMs"], &timeout) != nil || timeout != definition.TimeoutMS || metadataString(row, "matcher") != definition.Matcher || metadataString(row, "sourcePath") != filepath.Join(root, "hooks/hooks.json") || json.Unmarshal(row["runnable"], &runnable) != nil || !runnable {
			value.Reason = "hook-source-or-definition-mismatch"
			return value
		}
		seen[key] = true
	}
	for _, definition := range expected {
		if seen[definition.Event+"/"+definition.Mode] {
			continue
		}
		if !unsupported[definition.Event] || definition.Mode != "subagent-start" && definition.Mode != "subagent-stop" {
			value.Reason = "missing-required-hook-definition"
			return value
		}
		if !slices.Contains(value.Unsupported, definition.Event) {
			value.Unsupported = append(value.Unsupported, definition.Event)
		}
	}
	value.Canonical, value.Supported = true, len(seen)
	value.Partial = len(value.Unsupported) != 0
	value.Complete = !value.Partial
	value.Reason = "current-sdk-declarations"
	if value.Partial {
		value.Reason = "zcode-sdk-subagent-hooks-unsupported"
	}
	return value
}

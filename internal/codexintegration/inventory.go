package codexintegration

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"unicode"

	"github.com/lcgyl/tenetora/internal/installregistry"
)

type Inventory struct {
	Complete, Canonical, Trusted, Disabled bool
	Reason                                 string
	DefinitionSHA256, HostSHA256           string
}

func stringField(fields map[string]json.RawMessage, key string) (string, bool) {
	var value string
	err := json.Unmarshal(fields[key], &value)
	return value, err == nil && !bytes.Equal(bytes.TrimSpace(fields[key]), []byte("null"))
}

func canonicalEvent(event string) string {
	switch event {
	case "sessionStart":
		return "SessionStart"
	case "userPromptSubmit":
		return "UserPromptSubmit"
	case "preToolUse":
		return "PreToolUse"
	case "subagentStart":
		return "SubagentStart"
	case "subagentStop":
		return "SubagentStop"
	case "stop":
		return "Stop"
	}
	return ""
}

// AssessInventory compares all six host definitions, including disabled rows.
// The host's currentHash is opaque: it is bound into HostSHA256, not calculated
// as if it were our definition digest or copied into a trust approval.
func AssessInventory(rows []map[string]json.RawMessage, expected []Definition, osName, sourceKind string, expectedSourcePath ...string) Inventory {
	value := Inventory{Reason: "incomplete-hook-inventory"}
	definitionRaw, _ := json.Marshal(expected)
	value.DefinitionSHA256 = contentSHA(definitionRaw)
	if len(expected) != 6 || len(rows) != len(expected) || (sourceKind != "native-hooks" && sourceKind != "project-fallback") {
		return value
	}
	byEvent := map[string]Definition{}
	for _, definition := range expected {
		if _, duplicate := byEvent[definition.Event]; duplicate {
			return value
		}
		byEvent[definition.Event] = definition
	}
	seen := map[string]bool{}
	identities := []string{}
	trusted := true
	selectedPath := ""
	if len(expectedSourcePath) == 1 {
		var err error
		selectedPath, err = installregistry.NormalizePath(expectedSourcePath[0], "")
		if err != nil {
			value.Reason = "hook-source-path-unavailable"
			return value
		}
	}
	for _, row := range rows {
		event, ok := stringField(row, "eventName")
		if !ok {
			value.Reason = "invalid-hook-inventory"
			return value
		}
		event = canonicalEvent(event)
		definition, present := byEvent[event]
		if !present || seen[event] {
			value.Reason = "duplicate-or-unexpected-hook-definition"
			return value
		}
		seen[event] = true
		pluginID, pluginPresent := stringField(row, "pluginId")
		if raw, declared := row["pluginId"]; declared && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && !pluginPresent {
			value.Reason = "invalid-hook-plugin-id"
			return value
		}
		source, sourcePresent := stringField(row, "source")
		if !sourcePresent || sourceKind == "native-hooks" && (!pluginPresent || pluginID != PluginID || source != "plugin") || sourceKind == "project-fallback" && (pluginPresent && pluginID != "" || source != "project") {
			value.Reason = "hook-source-mismatch"
			return value
		}
		if selectedPath != "" {
			sourcePath, pathPresent := stringField(row, "sourcePath")
			actualPath, pathErr := installregistry.NormalizePath(sourcePath, "")
			if !pathPresent || pathErr != nil || actualPath != selectedPath {
				value.Reason = "hook-source-path-mismatch"
				return value
			}
		}
		handler, handlerPresent := stringField(row, "handlerType")
		if !handlerPresent || handler != "command" {
			value.Reason = "hook-handler-mismatch"
			return value
		}
		if raw, present := row["async"]; present {
			var asynchronous bool
			if json.Unmarshal(raw, &asynchronous) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || asynchronous {
				value.Reason = "hook-execution-mode-mismatch"
				return value
			}
		}
		command, ok := stringField(row, "command")
		wantCommand := definition.Command
		if osName == "windows" {
			wantCommand = definition.CommandWindows
		}
		if !ok || command != wantCommand {
			value.Reason = "hook-command-mismatch"
			return value
		}
		matcher := ""
		if raw := row["matcher"]; len(raw) != 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			if matcher, ok = stringField(row, "matcher"); !ok {
				value.Reason = "invalid-hook-matcher"
				return value
			}
		}
		var timeout int
		if json.Unmarshal(row["timeoutSec"], &timeout) != nil || timeout != definition.Timeout || matcher != definition.Matcher {
			value.Reason = "hook-definition-mismatch"
			return value
		}
		hash, ok := stringField(row, "currentHash")
		if !ok || hash == "" || len(hash) > 512 || strings.IndexFunc(hash, unicode.IsControl) >= 0 {
			value.Reason = "hook-current-hash-unavailable"
			return value
		}
		var enabled bool
		if json.Unmarshal(row["enabled"], &enabled) != nil || bytes.Equal(bytes.TrimSpace(row["enabled"]), []byte("null")) {
			value.Reason = "invalid-hook-enabled-state"
			return value
		}
		trust, ok := stringField(row, "trustStatus")
		if !ok {
			value.Reason = "invalid-hook-trust-state"
			return value
		}
		switch trust {
		case "trusted", "managed":
		case "modified", "untrusted":
			trusted = false
		default:
			value.Reason = "invalid-hook-trust-state"
			return value
		}
		value.Disabled = value.Disabled || !enabled
		identity, _ := json.Marshal([]string{event, pluginID, source, selectedPath, command, matcher, hash})
		identities = append(identities, string(identity))
	}
	sort.Strings(identities)
	raw, _ := json.Marshal(identities)
	value.HostSHA256 = contentSHA(raw)
	value.Complete, value.Canonical, value.Trusted = true, true, trusted && !value.Disabled
	value.Reason = "current-hook-inventory"
	if value.Disabled {
		value.Reason = "hook-disabled"
	} else if !trusted {
		value.Reason = "hook-trust-required"
	}
	return value
}

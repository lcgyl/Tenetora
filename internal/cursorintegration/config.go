package cursorintegration

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// ConfigAssessment describes observed definitions, never activation, workspace
// trust, managed ownership or permission to replace/delete shared config.
type ConfigAssessment struct {
	Complete, Canonical           bool
	NativeEntries, ForeignEntries int
	Reason, DefinitionSHA256      string
}

func integerEquals(raw json.RawMessage, expected int) bool {
	var value float64
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	return value == float64(expected)
}

func boolEquals(raw json.RawMessage, expected bool) bool {
	var value bool
	return !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && json.Unmarshal(raw, &value) == nil && value == expected
}

func configString(fields map[string]json.RawMessage, key string) (string, bool) {
	var value string
	raw, present := fields[key]
	valid := present && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && json.Unmarshal(raw, &value) == nil
	return value, valid
}

func cursorRuntimeCandidate(command string) bool {
	return strings.Contains(command, "--platform cursor") && (strings.Contains(command, "tenetora") || strings.Contains(command, "agent-harness")) || strings.Contains(command, "TENETORA_HOOK_PLATFORM=cursor") || strings.Contains(command, "AGENT_HARNESS_HOOK_PLATFORM=cursor")
}

// AssessConfig requires each original native entry exactly once while allowing
// unrelated hooks in the same user/project document. It does not modify bytes
// or infer that a byte match authenticates a previous installation.
func AssessConfig(raw []byte, expected []Definition) ConfigAssessment {
	value := ConfigAssessment{Reason: "cursor-config-invalid"}
	encoded, _ := json.Marshal(expected)
	value.DefinitionSHA256 = contentSHA(encoded)
	if len(expected) != 3 {
		value.Reason = "cursor-definition-contract-invalid"
		return value
	}
	byCommand := map[string]Definition{}
	byEvent := map[string]bool{}
	for _, definition := range expected {
		if definition.Command == "" || byEvent[definition.Event] {
			value.Reason = "cursor-definition-contract-invalid"
			return value
		}
		if _, duplicate := byCommand[definition.Command]; duplicate {
			value.Reason = "cursor-definition-contract-invalid"
			return value
		}
		byCommand[definition.Command], byEvent[definition.Event] = definition, true
	}
	var document map[string]json.RawMessage
	if strictjson.Decode(raw, &document) != nil || document == nil || !integerEquals(document["version"], 1) {
		return value
	}
	var hooks map[string][]map[string]json.RawMessage
	if json.Unmarshal(document["hooks"], &hooks) != nil || hooks == nil {
		return value
	}
	seen := map[string]bool{}
	for event, entries := range hooks {
		if entries == nil {
			return value
		}
		for _, entry := range entries {
			if entry == nil {
				return value
			}
			command, present := configString(entry, "command")
			definition, native := byCommand[command]
			if !present || !native {
				if present && cursorRuntimeCandidate(command) {
					value.Reason = "cursor-mixed-or-drifted-runtime"
					return value
				}
				if !present {
					kind, _ := configString(entry, "type")
					if _, valid := configString(entry, "prompt"); kind != "prompt" || !valid {
						return value
					}
				}
				value.ForeignEntries++
				continue
			}
			value.NativeEntries++
			if seen[event] || event != definition.Event {
				value.Reason = "cursor-duplicate-or-misplaced-native-hook"
				return value
			}
			if kind, declared := entry["type"]; declared && !bytes.Equal(bytes.TrimSpace(kind), []byte(`"command"`)) {
				value.Reason = "cursor-hook-definition-mismatch"
				return value
			}
			if !integerEquals(entry["timeout"], definition.Timeout) || !boolEquals(entry["failClosed"], definition.FailClosed) {
				value.Reason = "cursor-hook-definition-mismatch"
				return value
			}
			if definition.LoopLimit != nil {
				if !integerEquals(entry["loop_limit"], *definition.LoopLimit) {
					value.Reason = "cursor-hook-definition-mismatch"
					return value
				}
			} else if _, declared := entry["loop_limit"]; declared {
				value.Reason = "cursor-hook-definition-mismatch"
				return value
			}
			if _, declared := entry["matcher"]; declared {
				// No matcher narrows these three native callbacks. An added
				// matcher could silently skip a required pre-tool check.
				value.Reason = "cursor-hook-definition-mismatch"
				return value
			}
			seen[event] = true
		}
	}
	if len(seen) != len(expected) {
		value.Reason = "cursor-native-hooks-incomplete"
		return value
	}
	value.Complete, value.Canonical, value.Reason = true, true, "cursor-native-definitions-current"
	return value
}

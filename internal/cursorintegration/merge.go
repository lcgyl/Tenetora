package cursorintegration

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

type MergeResult struct {
	JSON    []byte
	Changed bool
}

// MergeConfig merges only caller-authenticated native definitions. ownedManaged
// is data supplied from the installer's authenticated history, never a sidecar
// whose own contents establish ownership.
func MergeConfig(existing, desired, ownedManaged []byte) (MergeResult, error) {
	return mergeConfigDocuments(existing, desired, ownedManaged, false)
}

// MergeRecordedConfig replays a caller-authenticated immutable projection.
// It does not use today's template as historical version authority.
func MergeRecordedConfig(existing, desired, ownedManaged []byte) (MergeResult, error) {
	return mergeConfigDocuments(existing, desired, ownedManaged, true)
}
func mergeConfigDocuments(existing, desired, ownedManaged []byte, recorded bool) (MergeResult, error) {
	current, err := decodeMergeConfig(existing, true)
	if err != nil {
		return MergeResult{}, err
	}
	var next *managedConfig
	if recorded {
		next, err = decodeRecordedManagedConfig(desired)
	} else {
		next, err = decodeManagedConfig(desired)
	}
	if err != nil {
		return MergeResult{}, err
	}
	var previous *managedConfig
	if ownedManaged != nil {
		previous, err = decodeRecordedManagedConfig(ownedManaged)
		if err != nil {
			return MergeResult{}, err
		}
	}
	remove := map[string]int{}
	if previous != nil {
		for event, original := range previous.entries {
			matches := 0
			for index, raw := range current.hooks[event] {
				if sameNativeEntry(raw, original) {
					remove[event] = index
					matches++
				}
			}
			if matches != 1 {
				return MergeResult{}, errors.New("Cursor owned hook is absent, changed or ambiguous; user configuration preserved")
			}
		}
	}
	for event, entries := range current.hooks {
		kept := make([]json.RawMessage, 0, len(entries))
		for index, raw := range entries {
			if selected, ok := remove[event]; ok && index == selected {
				continue
			}
			var entry map[string]json.RawMessage
			if json.Unmarshal(raw, &entry) != nil || entry == nil {
				return MergeResult{}, errors.New("Cursor hook entry is not an object")
			}
			if command, ok := configString(entry, "command"); ok && cursorRuntimeCandidate(command) {
				return MergeResult{}, errors.New("Cursor runtime hook has no exact native ownership; user configuration preserved")
			}
			kept = append(kept, raw)
		}
		current.hooks[event] = kept
	}
	for event, entry := range next.entries {
		current.hooks[event] = append(current.hooks[event], entry)
	}
	if _, present := current.fields["version"]; !present {
		current.fields["version"] = json.RawMessage("1")
	}
	hooks, err := json.Marshal(current.hooks)
	if err != nil {
		return MergeResult{}, err
	}
	current.fields["hooks"] = hooks
	merged, err := encode(current.fields)
	if err != nil || len(merged) > strictjson.MaxBytes {
		return MergeResult{}, errors.New("merged Cursor config exceeds the bounded document limit")
	}
	if assessment := AssessConfig(merged, next.definitions); !assessment.Canonical || !assessment.Complete {
		return MergeResult{}, errors.New("merged Cursor document does not satisfy the existing native definition contract")
	}
	// A current managed projection does not require moving foreign hooks or
	// formatting the user's unchanged file. Ownership was still checked above.
	if previous != nil && sameManaged(previous, next) {
		if assessment := AssessConfig(existing, next.definitions); assessment.Canonical && assessment.Complete {
			return MergeResult{JSON: append([]byte(nil), existing...)}, nil
		}
	}
	return MergeResult{JSON: merged, Changed: !bytes.Equal(existing, merged)}, nil
}

type mergeConfig struct {
	fields map[string]json.RawMessage
	hooks  map[string][]json.RawMessage
}

func decodeMergeConfig(raw []byte, absent bool) (mergeConfig, error) {
	value := mergeConfig{fields: map[string]json.RawMessage{}, hooks: map[string][]json.RawMessage{}}
	if absent && len(raw) == 0 {
		return value, nil
	}
	if strictjson.Decode(raw, &value.fields) != nil || value.fields == nil {
		return value, errors.New("Cursor config is not a bounded JSON object")
	}
	if version, present := value.fields["version"]; present && !integerEquals(version, 1) {
		return value, errors.New("Cursor config has an unsupported version")
	}
	if hooks, present := value.fields["hooks"]; present && !bytes.Equal(bytes.TrimSpace(hooks), []byte("null")) {
		if json.Unmarshal(hooks, &value.hooks) != nil || value.hooks == nil {
			return value, errors.New("Cursor hooks field is not an object")
		}
	}
	for _, entries := range value.hooks {
		if entries == nil {
			return value, errors.New("Cursor hook event is not a list")
		}
	}
	return value, nil
}

type managedConfig struct {
	entries     map[string]json.RawMessage
	definitions []Definition
}

func decodeManagedConfig(raw []byte) (*managedConfig, error) {
	document, err := decodeMergeConfig(raw, false)
	if err != nil || len(document.fields) != 2 || !integerEquals(document.fields["version"], 1) || len(document.hooks) != 3 {
		return nil, errors.New("Cursor native projection is not the generated three-event document")
	}
	// Reuse the current embedded event/failure-policy contract. Runtime path
	// authentication remains the caller's responsibility; this helper executes
	// no command and cannot turn a self-reported document into ownership.
	var template struct {
		Version int                                     `json:"version"`
		Hooks   map[string][]map[string]json.RawMessage `json:"hooks"`
	}
	templateRaw, err := templates.ReadFile("templates/hooks.json")
	if err != nil || strictjson.Decode(templateRaw, &template) != nil {
		return nil, errors.New("Cursor native template is unavailable")
	}
	result := &managedConfig{entries: map[string]json.RawMessage{}}
	prefix := ""
	for _, pair := range [][2]string{{"sessionStart", "session-start"}, {"beforeShellExecution", "pre-tool-commit"}, {"stop", "stop"}} {
		entries, defaults := document.hooks[pair[0]], template.Hooks[pair[0]]
		if len(entries) != 1 || len(defaults) != 1 {
			return nil, errors.New("Cursor native projection has an unexpected hook inventory")
		}
		var entry map[string]json.RawMessage
		if json.Unmarshal(entries[0], &entry) != nil || len(entry) != len(defaults[0]) {
			return nil, errors.New("Cursor native projection has unexpected hook fields")
		}
		command, ok := configString(entry, "command")
		suffix := " hook " + pair[1] + " --platform cursor"
		if !ok || !strings.HasSuffix(command, suffix) || !cursorRuntimeCandidate(command) {
			return nil, errors.New("Cursor native projection has an unexpected command")
		}
		currentPrefix := strings.TrimSuffix(command, suffix)
		if currentPrefix == "" || prefix != "" && prefix != currentPrefix {
			return nil, errors.New("Cursor native projection mixes runtime commands")
		}
		prefix = currentPrefix
		definition := Definition{Event: pair[0], Mode: pair[1], Command: command}
		if json.Unmarshal(defaults[0]["timeout"], &definition.Timeout) != nil || json.Unmarshal(defaults[0]["failClosed"], &definition.FailClosed) != nil || !integerEquals(entry["timeout"], definition.Timeout) || !boolEquals(entry["failClosed"], definition.FailClosed) {
			return nil, errors.New("Cursor native projection changes the original failure policy")
		}
		if limit, present := defaults[0]["loop_limit"]; present {
			var number int
			if json.Unmarshal(limit, &number) != nil || !integerEquals(entry["loop_limit"], number) {
				return nil, errors.New("Cursor native projection changes the original loop bound")
			}
			definition.LoopLimit = &number
		}
		result.entries[pair[0]] = entries[0]
		result.definitions = append(result.definitions, definition)
	}
	return result, nil
}

func sameNativeEntry(left, right json.RawMessage) bool {
	var a, b map[string]json.RawMessage
	if json.Unmarshal(left, &a) != nil || json.Unmarshal(right, &b) != nil || a == nil || len(a) != len(b) {
		return false
	}
	for key, raw := range b {
		var want, actual any
		if strictjson.Decode(raw, &want) != nil || strictjson.Decode(a[key], &actual) != nil {
			return false
		}
		if number, ok := want.(json.Number); ok {
			i, err := number.Int64()
			if err != nil || !integerEquals(a[key], int(i)) {
				return false
			}
		} else if want != actual {
			return false
		}
	}
	return true
}

func sameManaged(left, right *managedConfig) bool {
	for event, entry := range left.entries {
		if !sameNativeEntry(entry, right.entries[event]) {
			return false
		}
	}
	return true
}

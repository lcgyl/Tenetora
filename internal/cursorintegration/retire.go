package cursorintegration

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// RetireConfig removes only the exact caller-authenticated native projection.
// It always retains a JSON document, including foreign/disabled/trust fields
// and empty containers. Its inputs are data, never a source of ownership.
func RetireConfig(existing, ownedManaged []byte) (MergeResult, error) {
	return retireConfigDocuments(existing, ownedManaged, false)
}

// RetireRecordedConfig removes a caller-authenticated historical projection.
// Recorded grammar is not ownership; its caller supplies the exact prior
// terminal/receipt projection and captured authored Before.
func RetireRecordedConfig(existing, ownedManaged []byte) (MergeResult, error) {
	return retireConfigDocuments(existing, ownedManaged, true)
}
func retireConfigDocuments(existing, ownedManaged []byte, recorded bool) (MergeResult, error) {
	current, err := decodeMergeConfig(existing, false)
	if err != nil {
		return MergeResult{}, err
	}
	var owned *managedConfig
	if recorded {
		owned, err = decodeRecordedManagedConfig(ownedManaged)
	} else {
		owned, err = decodeManagedConfig(ownedManaged)
	}
	if err != nil {
		return MergeResult{}, err
	}
	remove := map[string]int{}
	for event, original := range owned.entries {
		matches := 0
		for index, entry := range current.hooks[event] {
			if sameNativeEntry(entry, original) {
				remove[event] = index
				matches++
			}
		}
		if matches != 1 {
			return MergeResult{}, errors.New("Cursor owned hook is absent, changed or ambiguous; user configuration preserved")
		}
	}
	for event, entries := range current.hooks {
		kept := make([]json.RawMessage, 0, len(entries))
		for index, raw := range entries {
			if selected, ok := remove[event]; ok && selected == index {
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
	hooks, err := json.Marshal(current.hooks)
	if err != nil {
		return MergeResult{}, err
	}
	current.fields["hooks"] = hooks
	merged, err := encode(current.fields)
	if err != nil || len(merged) > strictjson.MaxBytes {
		return MergeResult{}, errors.New("retired Cursor document exceeds the bounded document limit")
	}
	return MergeResult{JSON: merged, Changed: !bytes.Equal(existing, merged)}, nil
}

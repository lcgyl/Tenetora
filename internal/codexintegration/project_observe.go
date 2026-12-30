package codexintegration

import "reflect"

// MatchProjectDefinitions observes exact generated entries among preserved
// foreign configuration. It proves neither managed ownership nor permission
// to replace/remove anything; those require caller-authenticated native data.
func MatchProjectDefinitions(actual, desired []byte) bool {
	existing, err := decodeProject(actual, false)
	if err != nil {
		return false
	}
	expected, err := managedProject(desired)
	if err != nil {
		return false
	}
	seen := make([]int, len(expected.groups))
	for _, group := range existing.groups {
		for _, raw := range group.entries {
			entry, ok := raw.(map[string]any)
			if !ok {
				return false
			}
			for index, want := range expected.groups {
				definition := want.entries[0].(map[string]any)
				if entry["command"] != definition["command"] && entry["commandWindows"] != definition["commandWindows"] {
					continue
				}
				if group.event != want.event || !reflect.DeepEqual(group.metadata, want.metadata) || !reflect.DeepEqual(entry, definition) {
					return false
				}
				seen[index]++
			}
		}
	}
	for _, count := range seen {
		if count != 1 {
			return false
		}
	}
	return true
}

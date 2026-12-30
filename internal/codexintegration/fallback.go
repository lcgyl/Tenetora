package codexintegration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const ProjectOwnershipFormat = "tenetora-go-codex-project-hooks-v1"
const projectFallbackDescription = "Tenetora project fallback hooks for Codex"

// ProjectOwnership is a caller-authenticated native ownership carrier. Its
// self-consistent bytes and fingerprint do not prove a previous installation:
// the caller must authenticate its source before passing it to MergeProject.
// Python receipts, matching command text and an arbitrary on-disk JSON file
// are not ownership. Persistence, project binding and filesystem mode belong
// to the installer, not these pure projection/merge helpers.
type ProjectOwnership struct {
	Format             string `json:"format"`
	ManagedFingerprint string `json:"managed_fingerprint"`
	ManagedJSON        []byte `json:"managed_json"`
}

type MergeResult struct {
	JSON               []byte
	Changed            bool
	ManagedFingerprint string
	Ownership          *ProjectOwnership
}

type projectGroup struct {
	event    string
	index    int
	metadata map[string]any
	entries  []any
}

type projectDocument struct {
	value  map[string]any
	hooks  map[string]any
	groups []projectGroup
}

var projectEvents = []string{"PreToolUse", "SessionStart", "Stop", "SubagentStart", "SubagentStop", "UserPromptSubmit"}

func decodeProject(raw []byte, absent bool) (projectDocument, error) {
	var value map[string]any
	if absent && len(raw) == 0 {
		value = map[string]any{}
	} else if err := strictjson.Decode(raw, &value); err != nil || value == nil {
		return projectDocument{}, errors.New("Codex project hooks document is not a bounded JSON object")
	}
	document := projectDocument{value: value, hooks: map[string]any{}}
	if field, present := value["hooks"]; present {
		var ok bool
		document.hooks, ok = field.(map[string]any)
		if !ok {
			return projectDocument{}, errors.New("Codex project hooks field is not an object")
		}
	}
	events := make([]string, 0, len(document.hooks))
	for event := range document.hooks {
		events = append(events, event)
	}
	sort.Strings(events)
	for _, event := range events {
		groups, ok := document.hooks[event].([]any)
		if !ok {
			return projectDocument{}, errors.New("Codex project hook event is not a group list")
		}
		for index, rawGroup := range groups {
			group, ok := rawGroup.(map[string]any)
			if !ok {
				return projectDocument{}, errors.New("Codex project hook group is not an object")
			}
			entries, ok := group["hooks"].([]any)
			if !ok {
				return projectDocument{}, errors.New("Codex project hook group has no hook list")
			}
			metadata := map[string]any{}
			for key, field := range group {
				if key != "hooks" {
					metadata[key] = field
				}
			}
			document.groups = append(document.groups, projectGroup{event, index, metadata, entries})
		}
	}
	return document, nil
}

func managedProject(raw []byte) (projectDocument, error) {
	document, err := decodeProject(raw, false)
	if err != nil {
		return projectDocument{}, err
	}
	if len(document.hooks) != len(projectEvents) || len(document.groups) != len(projectEvents) {
		return projectDocument{}, errors.New("Codex fallback must contain the six native hook definitions")
	}
	for index, event := range projectEvents {
		group := document.groups[index]
		if group.event != event || group.index != 0 || len(group.entries) != 1 {
			return projectDocument{}, errors.New("Codex fallback has an unexpected native hook group")
		}
		entry, ok := group.entries[0].(map[string]any)
		if !ok || entry["type"] != "command" {
			return projectDocument{}, errors.New("Codex fallback native hook is not a command")
		}
		for _, key := range []string{"command", "commandWindows"} {
			command, ok := entry[key].(string)
			if !ok || strings.TrimSpace(command) == "" || strings.ContainsAny(command, "\x00\r\n") {
				return projectDocument{}, errors.New("Codex fallback native command is missing or ambiguous")
			}
		}
	}
	return document, nil
}

type projectManagedGroup struct {
	Event    string         `json:"event"`
	Metadata map[string]any `json:"metadata"`
	Hooks    []any          `json:"hooks"`
}

func projectOwnership(raw []byte) (*ProjectOwnership, projectDocument, error) {
	document, err := managedProject(raw)
	if err != nil {
		return nil, projectDocument{}, err
	}
	groups := make([]projectManagedGroup, 0, len(document.groups))
	for _, group := range document.groups {
		groups = append(groups, projectManagedGroup{group.event, group.metadata, group.entries})
	}
	canonical, err := json.Marshal(struct {
		Format string                `json:"format"`
		Groups []projectManagedGroup `json:"groups"`
	}{ProjectOwnershipFormat, groups})
	if err != nil {
		return nil, projectDocument{}, err
	}
	sum := sha256.Sum256(canonical)
	copyJSON := append([]byte(nil), raw...)
	return &ProjectOwnership{ProjectOwnershipFormat, hex.EncodeToString(sum[:]), copyJSON}, document, nil
}

// ProjectFallback retains the already-materialized trusted Go entry commands.
// It neither introduces a Python wrapper nor changes any of the six event,
// matcher, timeout or command contracts. No host configuration is read/written.
func ProjectFallback(value Package) ([]byte, error) {
	document, err := managedProject(value.HooksJSON)
	if err != nil {
		return nil, err
	}
	document.value["description"] = projectFallbackDescription
	raw, err := encode(document.value)
	if err != nil || len(raw) > strictjson.MaxBytes {
		return nil, errors.New("Codex fallback exceeds the bounded JSON document limit")
	}
	return raw, nil
}

// MergeProject projects explicit fallback configuration without taking over
// look-alike foreign entries. Only exact hooks in exact group metadata from a
// caller-authenticated ownership carrier may be replaced or removed. A nil
// desired document removes that owned subset; without ownership it is a no-op.
// Foreign top-level fields, groups, hooks and array order are preserved. Mode,
// tracked-file consent, backup, preference and writes are caller responsibilities.
func MergeProject(existing, desired []byte, owned *ProjectOwnership) (MergeResult, error) {
	current, err := decodeProject(existing, true)
	if err != nil {
		return MergeResult{}, err
	}
	var next projectDocument
	var ownership *ProjectOwnership
	if desired != nil {
		ownership, next, err = projectOwnership(desired)
		if err != nil {
			return MergeResult{}, err
		}
	}
	var previous projectDocument
	if owned != nil {
		verified, document, verifyErr := projectOwnership(owned.ManagedJSON)
		if verifyErr != nil || owned.Format != ProjectOwnershipFormat || verified == nil || owned.ManagedFingerprint != verified.ManagedFingerprint {
			return MergeResult{}, errors.New("Codex project ownership carrier is invalid or non-native")
		}
		previous = document
	}
	// Record exact locations before modifying any parsed array. Duplicated,
	// moved, deleted or edited managed hooks are a conflict, never authority to
	// drop the surrounding foreign hook configuration.
	remove := map[string]map[int]map[int]bool{}
	for _, original := range previous.groups {
		foundGroup, foundEntry, matches := -1, -1, 0
		for _, group := range current.groups {
			if group.event != original.event || !reflect.DeepEqual(group.metadata, original.metadata) {
				continue
			}
			for index, entry := range group.entries {
				if reflect.DeepEqual(entry, original.entries[0]) {
					foundGroup, foundEntry, matches = group.index, index, matches+1
				}
			}
		}
		if matches != 1 {
			return MergeResult{}, errors.New("Codex managed hook is absent, changed or ambiguous; foreign configuration preserved")
		}
		if remove[original.event] == nil {
			remove[original.event] = map[int]map[int]bool{}
		}
		if remove[original.event][foundGroup] == nil {
			remove[original.event][foundGroup] = map[int]bool{}
		}
		remove[original.event][foundGroup][foundEntry] = true
	}
	commands := map[string]bool{}
	for _, document := range []projectDocument{previous, next} {
		for _, group := range document.groups {
			entry := group.entries[0].(map[string]any)
			commands[entry["command"].(string)] = true
			commands[entry["commandWindows"].(string)] = true
		}
	}
	for event, rawGroups := range current.hooks {
		groups := rawGroups.([]any)
		kept := make([]any, 0, len(groups))
		for groupIndex, rawGroup := range groups {
			group := rawGroup.(map[string]any)
			entries := group["hooks"].([]any)
			remaining := make([]any, 0, len(entries))
			for entryIndex, rawEntry := range entries {
				if remove[event][groupIndex][entryIndex] {
					continue
				}
				if entry, ok := rawEntry.(map[string]any); ok {
					for _, key := range []string{"command", "commandWindows"} {
						if command, ok := entry[key].(string); ok && commands[command] {
							return MergeResult{}, errors.New("Codex hook command collides without exact native ownership; foreign configuration preserved")
						}
					}
				}
				remaining = append(remaining, rawEntry)
			}
			if len(remaining) != 0 || len(remove[event][groupIndex]) == 0 {
				group["hooks"] = remaining
				kept = append(kept, group)
			}
		}
		if len(kept) == 0 && len(remove[event]) != 0 {
			delete(current.hooks, event)
		} else {
			current.hooks[event] = kept
		}
	}
	if desired != nil {
		for event, rawGroups := range next.hooks {
			groups, _ := current.hooks[event].([]any)
			current.hooks[event] = append(groups, rawGroups.([]any)...)
		}
		if _, exists := current.value["description"]; !exists {
			if description, ok := next.value["description"].(string); ok {
				current.value["description"] = description
			}
		}
	}
	// An unowned removal must preserve even an absent hooks field and exact
	// existing bytes. Ordinary no-change merges also avoid formatting churn.
	if desired == nil && owned == nil {
		return MergeResult{JSON: append([]byte(nil), existing...)}, nil
	}
	current.value["hooks"] = current.hooks
	encoded, err := encode(current.value)
	if err != nil || len(encoded) > strictjson.MaxBytes {
		return MergeResult{}, errors.New("merged Codex hooks exceed the bounded JSON document limit")
	}
	var before any
	if len(existing) == 0 {
		before = map[string]any{}
	} else if err := strictjson.Decode(existing, &before); err != nil {
		return MergeResult{}, err
	}
	changed := !reflect.DeepEqual(before, current.value)
	if !changed {
		encoded = append([]byte(nil), existing...)
	}
	result := MergeResult{JSON: encoded, Changed: changed, Ownership: ownership}
	if ownership != nil {
		result.ManagedFingerprint = ownership.ManagedFingerprint
	}
	// No returned slice aliases the inputs, including a no-change result.
	result.JSON = bytes.Clone(result.JSON)
	return result, nil
}

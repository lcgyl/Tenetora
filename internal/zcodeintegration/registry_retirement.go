package zcodeintegration

import (
	"bytes"
	"encoding/json"
)

// IsRegistryDataOnly identifies opaque user data, never a partially specified
// registration. Presence of any managed field, even null/empty, keeps the
// ordinary strict registry path/identity checks in force.
func IsRegistryDataOnly(row map[string]json.RawMessage) bool {
	if row == nil {
		return false
	}
	for _, field := range registryManagedFields {
		if _, present := row[field]; present {
			return false
		}
	}
	return true
}

// RetireRegistryMetadata removes only the exact managed user registration.
// Unknown fields remain as an opaque data object at the same array position;
// removing its registration identity and executable paths does not delete that
// user data. The caller must authenticate the actual Before, roots, mode and
// publication journal. Matching metadata alone grants no filesystem authority.
func RetireRegistryMetadata(raw, expectedManaged []byte) ([]byte, error) {
	data, err := desiredMetadata("registry", expectedManaged)
	if err != nil {
		return nil, ErrMetadata
	}
	wanted, ok := data["user"].(map[string]any)
	if !ok {
		return nil, ErrMetadata
	}
	version, _ := wanted["version"].(string)
	installPath, _ := wanted["installPath"].(string)
	if version == "" || installPath == "" || ValidateRegistryProjection(version, installPath, expectedManaged) != nil {
		return nil, ErrMetadata
	}
	managed, foreign, err := SplitMetadata("registry", raw)
	if err != nil || !bytes.Equal(managed, expectedManaged) {
		return nil, ErrMetadata
	}
	root, err := decodeMetadata("registry", raw)
	if err != nil {
		return nil, ErrMetadata
	}
	row, index, err := zcodeUserRow(root)
	if err != nil || row == nil || index < 0 {
		return nil, ErrMetadata
	}
	for _, key := range registryManagedFields {
		delete(row, key)
	}
	if len(row) == 0 {
		rows := root["plugins"].([]any)
		root["plugins"] = append(rows[:index], rows[index+1:]...)
	}
	retired, err := json.MarshalIndent(root, "", "  ")
	if err != nil || len(retired)+1 > MaxMetadataBytes {
		return nil, ErrMetadata
	}
	retired = append(retired, '\n')
	_, afterForeign, err := SplitMetadata("registry", retired)
	if err != nil || afterForeign != foreign {
		return nil, ErrMetadata
	}
	return retired, nil
}

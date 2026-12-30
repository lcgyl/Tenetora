package zcodeintegration

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const MetadataFormat = "tenetora-go-zcode-managed-metadata-v1"
const MaxMetadataBytes = 1024 * 1024

var ErrMetadata = errors.New("ZCode metadata cannot be projected safely")

var registryManagedFields = []string{"id", "name", "displayName", "marketplace", "version", "installPath", "installedAt", "updatedAt", "scope", "source"}

type metadataProjection struct {
	Format string         `json:"format"`
	Kind   string         `json:"kind"`
	Data   map[string]any `json:"data"`
}

func metadataObject(parent map[string]any, key string) (map[string]any, bool, error) {
	value, present := parent[key]
	if !present {
		return nil, false, nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false, ErrMetadata
	}
	return object, true, nil
}
func decodeMetadata(kind string, raw []byte) (map[string]any, error) {
	if kind != "registry" && kind != "config" {
		return nil, ErrMetadata
	}
	if raw == nil {
		if kind == "registry" {
			return map[string]any{"version": json.Number("1"), "plugins": []any{}}, nil
		}
		return map[string]any{}, nil
	}
	var root map[string]any
	if len(raw) == 0 || strictjson.DecodeBounded(raw, &root, MaxMetadataBytes) != nil || root == nil {
		return nil, ErrMetadata
	}
	if kind == "registry" {
		version, ok := root["version"].(json.Number)
		if !ok || string(version) != "1" {
			return nil, ErrMetadata
		}
		if _, ok := root["plugins"].([]any); !ok {
			return nil, ErrMetadata
		}
	}
	return root, nil
}

func zcodeUserRow(root map[string]any) (map[string]any, int, error) {
	rows := root["plugins"].([]any)
	var selected map[string]any
	index := -1
	for i, value := range rows {
		row, ok := value.(map[string]any)
		if !ok || row["id"] != PluginID {
			continue // foreign records remain opaque, including other scopes
		}
		if row["scope"] != "user" {
			continue
		}
		if index >= 0 {
			return nil, -1, ErrMetadata
		}
		selected, index = row, i
	}
	return selected, index, nil
}

// SplitMetadata controls one user-scoped registration row and one enabled key.
// Unknown fields inside that row, other scopes/plugins, master enablement,
// options/credentials and all other user values remain foreign.
func SplitMetadata(kind string, raw []byte) (managedJSON []byte, foreignSHA string, err error) {
	root, err := decodeMetadata(kind, raw)
	if err != nil {
		return nil, "", err
	}
	data := map[string]any{}
	if kind == "registry" {
		row, index, err := zcodeUserRow(root)
		if err != nil {
			return nil, "", err
		}
		if row != nil {
			managed := map[string]any{}
			for _, key := range registryManagedFields {
				if value, present := row[key]; present {
					if _, ok := value.(string); !ok {
						return nil, "", ErrMetadata
					}
					managed[key] = value
					delete(row, key)
				}
			}
			data["user"] = managed
			if len(row) == 0 {
				rows := root["plugins"].([]any)
				root["plugins"] = append(rows[:index], rows[index+1:]...)
			}
		}
	} else {
		plugins, _, err := metadataObject(root, "plugins")
		if err != nil {
			return nil, "", err
		}
		if plugins != nil {
			enabled, _, err := metadataObject(plugins, "enabledPlugins")
			if err != nil {
				return nil, "", err
			}
			if value, present := enabled[PluginID]; present {
				if _, ok := value.(bool); !ok {
					return nil, "", ErrMetadata
				}
				data["enabled"] = value
				delete(enabled, PluginID)
			}
			if enabled != nil && len(enabled) == 0 {
				delete(plugins, "enabledPlugins")
			}
			if len(plugins) == 0 {
				delete(root, "plugins")
			}
		}
	}
	foreign, err := json.Marshal(root)
	if err != nil {
		return nil, "", ErrMetadata
	}
	managed, err := json.Marshal(metadataProjection{MetadataFormat, kind, data})
	if err != nil {
		return nil, "", ErrMetadata
	}
	return managed, contentSHA(foreign), nil
}

func desiredMetadata(kind string, raw []byte) (map[string]any, error) {
	var projection metadataProjection
	if len(raw) == 0 || strictjson.DecodeBounded(raw, &projection, MaxMetadataBytes) != nil || projection.Format != MetadataFormat || projection.Kind != kind || projection.Data == nil {
		return nil, ErrMetadata
	}
	for key, value := range projection.Data {
		switch {
		case kind == "config" && key == "enabled":
			if _, ok := value.(bool); !ok {
				return nil, ErrMetadata
			}
		case kind == "registry" && key == "user":
			row, ok := value.(map[string]any)
			if !ok || row["id"] != PluginID || row["scope"] != "user" {
				return nil, ErrMetadata
			}
			for field, value := range row {
				known := false
				for _, candidate := range registryManagedFields {
					known = known || field == candidate
				}
				text, ok := value.(string)
				if !known || !ok || len(text) > 16*1024 || strings.ContainsAny(text, "\x00\r\n") {
					return nil, ErrMetadata
				}
			}
		default:
			return nil, ErrMetadata
		}
	}
	return projection.Data, nil
}

// MergeMetadata is content only. Actual Before/ownership/mode/root binding must
// be authenticated by the publication journal; matching fields are not proof.
func MergeMetadata(kind string, currentRaw, desiredManaged []byte) ([]byte, error) {
	root, err := decodeMetadata(kind, currentRaw)
	if err != nil {
		return nil, err
	}
	currentManaged, foreign, err := SplitMetadata(kind, currentRaw)
	if err != nil {
		return nil, err
	}
	wanted, err := desiredMetadata(kind, desiredManaged)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(metadataProjection{MetadataFormat, kind, wanted})
	if err != nil {
		return nil, ErrMetadata
	}
	if bytes.Equal(currentManaged, canonical) {
		return bytes.Clone(currentRaw), nil
	}
	if kind == "registry" {
		row, index, err := zcodeUserRow(root)
		if err != nil {
			return nil, err
		}
		desired, present := wanted["user"].(map[string]any)
		if row == nil {
			row = map[string]any{}
		}
		for _, key := range registryManagedFields {
			delete(row, key)
		}
		rows := root["plugins"].([]any)
		if !present {
			if len(row) != 0 {
				return nil, ErrMetadata // cannot remove ordinary nested user data
			}
			if index >= 0 {
				rows = append(rows[:index], rows[index+1:]...)
			}
		} else {
			for key, value := range desired {
				row[key] = value
			}
			if index >= 0 {
				rows[index] = row
			} else {
				rows = append(rows, row)
			}
		}
		root["plugins"] = rows
	} else {
		plugins, _, _ := metadataObject(root, "plugins")
		if plugins == nil {
			plugins = map[string]any{}
		}
		enabled, _, _ := metadataObject(plugins, "enabledPlugins")
		if enabled == nil {
			enabled = map[string]any{}
		}
		if value, present := wanted["enabled"]; present {
			enabled[PluginID] = value
		} else {
			delete(enabled, PluginID)
		}
		if len(enabled) == 0 {
			delete(plugins, "enabledPlugins")
		} else {
			plugins["enabledPlugins"] = enabled
		}
		if len(plugins) == 0 {
			delete(root, "plugins")
		} else {
			root["plugins"] = plugins
		}
	}
	merged, err := json.MarshalIndent(root, "", "  ")
	if err != nil || len(merged)+1 > MaxMetadataBytes {
		return nil, ErrMetadata
	}
	merged = append(merged, '\n')
	_, afterForeign, err := SplitMetadata(kind, merged)
	if err != nil || afterForeign != foreign {
		return nil, ErrMetadata
	}
	return merged, nil
}

// RegistryProjection describes native registration without installing or
// approving it. Source names the same retained package as installPath.
func RegistryProjection(version, installPath, installedAt, updatedAt string) ([]byte, error) {
	row := map[string]any{"id": PluginID, "name": "tenetora", "displayName": "Tenetora", "marketplace": "tenetora-local", "version": version, "installPath": installPath, "installedAt": installedAt, "updatedAt": updatedAt, "scope": "user", "source": installPath}
	raw, err := json.Marshal(metadataProjection{MetadataFormat, "registry", map[string]any{"user": row}})
	if err != nil {
		return nil, ErrMetadata
	}
	_, err = desiredMetadata("registry", raw)
	return raw, err
}
func EnabledProjection() []byte {
	raw, _ := json.Marshal(metadataProjection{MetadataFormat, "config", map[string]any{"enabled": true}})
	return raw
}

// RegistryIdentityCount observes canonical identity collisions across legacy
// scopes. It grants no permission to delete or replace any matching record.
func RegistryIdentityCount(raw []byte) (int, bool, error) {
	root, err := decodeMetadata("registry", raw)
	if err != nil {
		return 0, false, err
	}
	count, allUser := 0, true
	for _, value := range root["plugins"].([]any) {
		row, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if row["id"] == PluginID || row["name"] == "tenetora" && row["marketplace"] == "tenetora-local" {
			count++
			allUser = allUser && row["id"] == PluginID && row["scope"] == "user"
		}
	}
	return count, allUser, nil
}

// MasterEnabled preserves the user policy. Per-plugin registration must never
// turn a disabled master switch into an enabled runtime.
func MasterEnabled(raw []byte) (bool, error) {
	root, err := decodeMetadata("config", raw)
	if err != nil {
		return false, err
	}
	plugins, _, err := metadataObject(root, "plugins")
	if err != nil {
		return false, err
	}
	if value, present := plugins["enabled"]; present {
		enabled, ok := value.(bool)
		if !ok {
			return false, ErrMetadata
		}
		return enabled, nil
	}
	return true, nil
}

func ValidateRegistryProjection(version, installPath string, raw []byte) error {
	data, err := desiredMetadata("registry", raw)
	if err != nil {
		return err
	}
	row, ok := data["user"].(map[string]any)
	if !ok || len(row) != len(registryManagedFields) || row["version"] != version || row["installPath"] != installPath || row["source"] != installPath || row["name"] != "tenetora" || row["displayName"] != "Tenetora" || row["marketplace"] != "tenetora-local" {
		return ErrMetadata
	}
	for _, key := range []string{"installedAt", "updatedAt"} {
		text, _ := row[key].(string)
		if _, err := time.Parse(time.RFC3339Nano, text); err != nil {
			return ErrMetadata
		}
	}
	return nil
}

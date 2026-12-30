package installunit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const claudeMetadataProjectionFormat = "tenetora-claude-managed-projection-v1"
const claudeMetadataPlugin = "tenetora@tenetora-local"
const claudeMetadataMarket = "tenetora-local"
const claudeMetadataBytes = 512 * 1024

var claudeUserFields = []string{"scope", "installPath", "version", "installedAt", "lastUpdated"}

type claudeMetadataEnvelope struct {
	Format string         `json:"format"`
	Kind   string         `json:"kind"`
	Data   map[string]any `json:"data"`
}

// The projection is content only. It cannot authenticate a file, prove the SDK
// wrote it, authorize an install, or transfer ownership of a user document.
func claudeSplitMetadata(kind string, raw []byte) ([]byte, string, error) {
	root, err := claudeMetadataDocument(kind, raw)
	if err != nil {
		return nil, "", err
	}
	data, foreign, err := claudeMetadataParts(kind, root)
	if err != nil {
		return nil, "", err
	}
	projection, err := json.Marshal(claudeMetadataEnvelope{claudeMetadataProjectionFormat, kind, data})
	if err != nil || len(projection) > claudeMetadataBytes {
		return nil, "", errors.New("Claude managed projection exceeds its bound")
	}
	foreignRaw, err := json.Marshal(struct {
		Kind string
		Data map[string]any
	}{kind, foreign})
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(foreignRaw)
	return projection, hex.EncodeToString(sum[:]), nil
}

// claudeMergeMetadata changes only the exact controlled projection. Actual
// current foreign values are preserved, including nested values in our row.
// The caller still has to bind this proposal to the original file version.
func claudeMergeMetadata(kind string, currentRaw, desiredManaged []byte) ([]byte, error) {
	root, err := claudeMetadataDocument(kind, currentRaw)
	if err != nil {
		return nil, err
	}
	_, beforeForeign, err := claudeSplitMetadata(kind, currentRaw)
	if err != nil {
		return nil, err
	}
	desired, err := claudeMetadataDesired(kind, desiredManaged)
	if err != nil {
		return nil, err
	}
	switch kind {
	case "settings":
		enabled, _ := claudeOptionalObject(root, "enabledPlugins")
		if value, present := desired["enabled"]; present {
			if enabled == nil {
				enabled = map[string]any{}
				root["enabledPlugins"] = enabled
			}
			enabled[claudeMetadataPlugin] = value
		} else if enabled != nil {
			delete(enabled, claudeMetadataPlugin)
			if len(enabled) == 0 {
				delete(root, "enabledPlugins")
			}
		}
		markets, _ := claudeOptionalObject(root, "extraKnownMarketplaces")
		var row map[string]any
		if markets != nil {
			row, _ = claudeOptionalObject(markets, claudeMetadataMarket)
		}
		wanted, _ := desired["marketplace"].(map[string]any)
		next, err := claudeMergeMarket(row, wanted, false)
		if err != nil {
			return nil, err
		}
		if next != nil {
			if markets == nil {
				markets = map[string]any{}
				root["extraKnownMarketplaces"] = markets
			}
			markets[claudeMetadataMarket] = next
		} else if markets != nil {
			delete(markets, claudeMetadataMarket)
			if len(markets) == 0 {
				delete(root, "extraKnownMarketplaces")
			}
		}
	case "marketplaces":
		row, _ := claudeOptionalObject(root, claudeMetadataMarket)
		wanted, _ := desired["marketplace"].(map[string]any)
		next, err := claudeMergeMarket(row, wanted, true)
		if err != nil {
			return nil, err
		}
		if next == nil {
			delete(root, claudeMetadataMarket)
		} else {
			root[claudeMetadataMarket] = next
		}
	case "installed":
		plugins := root["plugins"].(map[string]any)
		values, _ := plugins[claudeMetadataPlugin].([]any)
		wanted, _ := desired["user"].(map[string]any)
		found := false
		next := []any{}
		for _, value := range values {
			row := value.(map[string]any)
			if row["scope"] != "user" {
				next = append(next, row)
				continue
			}
			found = true
			extra := claudeCloneObject(row)
			claudeRemove(extra, claudeUserFields...)
			if wanted == nil {
				if len(extra) > 0 {
					return nil, errors.New("cannot remove Claude user registration containing foreign fields")
				}
				continue
			}
			for key, value := range wanted {
				extra[key] = claudeClone(value)
			}
			next = append(next, extra)
		}
		if !found && wanted != nil {
			next = append(next, claudeCloneObject(wanted))
		}
		if len(next) == 0 {
			delete(plugins, claudeMetadataPlugin)
		} else {
			plugins[claudeMetadataPlugin] = next
		}
	default:
		return nil, errors.New("unknown Claude metadata kind")
	}
	output, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, err
	}
	output = append(output, '\n')
	if len(output) > claudeMetadataBytes {
		return nil, errors.New("Claude metadata proposal exceeds its bound")
	}
	_, afterForeign, err := claudeSplitMetadata(kind, output)
	if err != nil {
		return nil, err
	}
	if afterForeign != beforeForeign {
		return nil, errors.New("Claude metadata merge changed a foreign field")
	}
	return output, nil
}

func claudeMetadataDocument(kind string, raw []byte) (map[string]any, error) {
	if kind != "settings" && kind != "installed" && kind != "marketplaces" {
		return nil, errors.New("unknown Claude metadata kind")
	}
	var root map[string]any
	if raw == nil {
		root = map[string]any{}
		if kind == "installed" {
			root["version"] = json.Number("2")
			root["plugins"] = map[string]any{}
		}
	} else {
		if err := strictjson.DecodeBounded(raw, &root, claudeMetadataBytes); err != nil {
			return nil, err
		}
		if root == nil {
			return nil, errors.New("Claude metadata must be a non-null object")
		}
	}
	switch kind {
	case "settings":
		enabled, err := claudeOptionalObject(root, "enabledPlugins")
		if err != nil {
			return nil, err
		}
		for _, value := range enabled {
			if _, ok := value.(bool); !ok {
				return nil, errors.New("Claude enabled plugin state must be boolean")
			}
		}
		markets, err := claudeOptionalObject(root, "extraKnownMarketplaces")
		if err != nil {
			return nil, err
		}
		for _, value := range markets {
			if _, err := claudeObject(value); err != nil {
				return nil, errors.New("Claude extra marketplace entry must be an object")
			}
		}
		if row, present := markets[claudeMetadataMarket]; present {
			object, _ := claudeObject(row)
			if err := claudeValidateMarket(object, false, false); err != nil {
				return nil, err
			}
		}
	case "marketplaces":
		if row, present := root[claudeMetadataMarket]; present {
			object, err := claudeObject(row)
			if err != nil {
				return nil, err
			}
			if err := claudeValidateMarket(object, true, false); err != nil {
				return nil, err
			}
		}
	case "installed":
		if version, ok := root["version"].(json.Number); !ok || version.String() != "2" {
			return nil, errors.New("unsupported Claude installed plugin metadata version")
		}
		value, present := root["plugins"]
		if !present {
			return nil, errors.New("Claude installed plugin metadata has no plugins object")
		}
		plugins, err := claudeObject(value)
		if err != nil {
			return nil, err
		}
		if len(plugins) > 256 {
			return nil, errors.New("Claude plugin metadata exceeds its entry bound")
		}
		for id, value := range plugins {
			rows, ok := value.([]any)
			if !ok || rows == nil || len(rows) > 256 {
				return nil, errors.New("Claude plugin registrations must be a bounded array")
			}
			users := 0
			for _, value := range rows {
				row, err := claudeObject(value)
				if err != nil {
					return nil, err
				}
				scope, ok := row["scope"].(string)
				if !ok || scope == "" {
					return nil, errors.New("Claude plugin registration requires a scope")
				}
				if id != claudeMetadataPlugin {
					continue
				}
				if scope != "user" && scope != "project" && scope != "local" {
					return nil, errors.New("unsupported Tenetora Claude registration scope")
				}
				if scope == "user" {
					users++
					if users > 1 {
						return nil, errors.New("multiple Claude user registrations are ambiguous")
					}
					if err := claudeValidateUser(row, false); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return root, nil
}

func claudeMetadataParts(kind string, root map[string]any) (map[string]any, map[string]any, error) {
	foreign := claudeCloneObject(root)
	managed := map[string]any{}
	switch kind {
	case "settings":
		enabled, _ := claudeOptionalObject(foreign, "enabledPlugins")
		if value, present := enabled[claudeMetadataPlugin]; present {
			managed["enabled"] = value
			delete(enabled, claudeMetadataPlugin)
		}
		if enabled != nil && len(enabled) == 0 {
			delete(foreign, "enabledPlugins")
		}
		markets, _ := claudeOptionalObject(foreign, "extraKnownMarketplaces")
		if value, present := markets[claudeMetadataMarket]; present {
			row := value.(map[string]any)
			part := claudeExtractMarket(row, false)
			managed["marketplace"] = part
			if len(row) == 0 {
				delete(markets, claudeMetadataMarket)
			}
		}
		if markets != nil && len(markets) == 0 {
			delete(foreign, "extraKnownMarketplaces")
		}
	case "marketplaces":
		if value, present := foreign[claudeMetadataMarket]; present {
			row := value.(map[string]any)
			managed["marketplace"] = claudeExtractMarket(row, true)
			if len(row) == 0 {
				delete(foreign, claudeMetadataMarket)
			}
		}
	case "installed":
		plugins := foreign["plugins"].(map[string]any)
		rows, _ := plugins[claudeMetadataPlugin].([]any)
		remaining := []any{}
		for _, value := range rows {
			row := value.(map[string]any)
			if row["scope"] != "user" {
				remaining = append(remaining, row)
				continue
			}
			part := map[string]any{}
			for _, field := range claudeUserFields {
				if value, present := row[field]; present {
					part[field] = claudeClone(value)
					delete(row, field)
				}
			}
			managed["user"] = part
			if len(row) > 0 {
				row["scope"] = "user"
				remaining = append(remaining, row)
			}
		}
		if len(remaining) == 0 {
			delete(plugins, claudeMetadataPlugin)
		} else {
			plugins[claudeMetadataPlugin] = remaining
		}
	default:
		return nil, nil, errors.New("unknown Claude metadata kind")
	}
	return managed, foreign, nil
}

func claudeMetadataDesired(kind string, raw []byte) (map[string]any, error) {
	if raw == nil {
		return map[string]any{}, nil
	}
	if len(raw) > claudeMetadataBytes {
		return nil, errors.New("Claude managed projection exceeds its bound")
	}
	var envelope claudeMetadataEnvelope
	if err := strictjson.DecodeFields(raw, &envelope, "format", "kind", "data"); err != nil {
		return nil, err
	}
	if envelope.Format != claudeMetadataProjectionFormat || envelope.Kind != kind || envelope.Data == nil {
		return nil, errors.New("Claude managed projection format/kind is invalid")
	}
	data := envelope.Data
	switch kind {
	case "settings":
		if err := claudeOnly(data, "enabled", "marketplace"); err != nil {
			return nil, err
		}
		if value, present := data["enabled"]; present {
			if _, ok := value.(bool); !ok {
				return nil, errors.New("Claude desired enabled state must be boolean")
			}
		}
		if value, present := data["marketplace"]; present {
			row, err := claudeObject(value)
			if err != nil {
				return nil, err
			}
			if err := claudeValidateMarket(row, false, true); err != nil {
				return nil, err
			}
		}
	case "marketplaces":
		if err := claudeOnly(data, "marketplace"); err != nil {
			return nil, err
		}
		if value, present := data["marketplace"]; present {
			row, err := claudeObject(value)
			if err != nil {
				return nil, err
			}
			if err := claudeValidateMarket(row, true, true); err != nil {
				return nil, err
			}
		}
	case "installed":
		if err := claudeOnly(data, "user"); err != nil {
			return nil, err
		}
		if value, present := data["user"]; present {
			row, err := claudeObject(value)
			if err != nil {
				return nil, err
			}
			if err := claudeValidateUser(row, true); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("unknown Claude metadata kind")
	}
	return data, nil
}

func claudeValidateMarket(row map[string]any, registry, exact bool) error {
	if exact {
		allowed := []string{"source"}
		if registry {
			allowed = append(allowed, "installLocation", "lastUpdated")
		}
		if err := claudeOnly(row, allowed...); err != nil {
			return err
		}
	}
	source, err := claudeObject(row["source"])
	if err != nil {
		return errors.New("Claude local marketplace requires a source object")
	}
	if exact {
		if err := claudeOnly(source, "source", "path"); err != nil {
			return err
		}
	}
	if source["source"] != "directory" {
		return errors.New("unsupported Claude marketplace source kind")
	}
	if err := claudeMetadataString(source["path"], 4096); err != nil {
		return fmt.Errorf("invalid Claude marketplace path: %w", err)
	}
	if registry {
		if value, present := row["installLocation"]; present {
			if err := claudeMetadataString(value, 4096); err != nil {
				return err
			}
		}
		if value, present := row["lastUpdated"]; present {
			if err := claudeMetadataTime(value); err != nil {
				return err
			}
		}
	}
	return nil
}
func claudeValidateUser(row map[string]any, exact bool) error {
	if exact {
		if err := claudeOnly(row, claudeUserFields...); err != nil {
			return err
		}
	}
	if row["scope"] != "user" {
		return errors.New("desired Claude registration must be user-scoped")
	}
	for key, limit := range map[string]int{"installPath": 4096, "version": 128} {
		if err := claudeMetadataString(row[key], limit); err != nil {
			return fmt.Errorf("invalid Claude registration %s: %w", key, err)
		}
	}
	for _, key := range []string{"installedAt", "lastUpdated"} {
		if value, present := row[key]; present {
			if err := claudeMetadataTime(value); err != nil {
				return err
			}
		}
	}
	return nil
}
func claudeExtractMarket(row map[string]any, registry bool) map[string]any {
	part := map[string]any{}
	source := row["source"].(map[string]any)
	known := map[string]any{}
	for _, key := range []string{"source", "path"} {
		known[key] = claudeClone(source[key])
		delete(source, key)
	}
	part["source"] = known
	if len(source) == 0 {
		delete(row, "source")
	}
	if registry {
		for _, key := range []string{"installLocation", "lastUpdated"} {
			if value, present := row[key]; present {
				part[key] = claudeClone(value)
				delete(row, key)
			}
		}
	}
	return part
}
func claudeMergeMarket(current, desired map[string]any, registry bool) (map[string]any, error) {
	remaining := claudeCloneObject(current)
	if current != nil {
		_ = claudeExtractMarket(remaining, registry)
	}
	if desired == nil {
		if len(remaining) > 0 {
			return nil, errors.New("cannot remove Claude marketplace containing foreign fields")
		}
		return nil, nil
	}
	if remaining == nil {
		remaining = map[string]any{}
	}
	oldSource, _ := claudeOptionalObject(remaining, "source")
	if oldSource == nil {
		oldSource = map[string]any{}
	}
	wantedSource := desired["source"].(map[string]any)
	for key, value := range wantedSource {
		oldSource[key] = claudeClone(value)
	}
	remaining["source"] = oldSource
	if registry {
		for _, key := range []string{"installLocation", "lastUpdated"} {
			if value, present := desired[key]; present {
				remaining[key] = claudeClone(value)
			}
		}
	}
	return remaining, nil
}
func claudeOptionalObject(root map[string]any, key string) (map[string]any, error) {
	value, present := root[key]
	if !present {
		return nil, nil
	}
	return claudeObject(value)
}
func claudeObject(value any) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok || object == nil {
		return nil, errors.New("Claude metadata field must be a non-null object")
	}
	return object, nil
}
func claudeOnly(object map[string]any, allowed ...string) error {
	keys := map[string]bool{}
	for _, key := range allowed {
		keys[key] = true
	}
	for key := range object {
		if !keys[key] {
			return errors.New("Claude managed projection contains an unknown field")
		}
	}
	return nil
}
func claudeMetadataString(value any, limit int) error {
	text, ok := value.(string)
	if !ok || text == "" || len(text) > limit || strings.ContainsAny(text, "\x00\r\n") {
		return errors.New("Claude metadata string is invalid")
	}
	return nil
}
func claudeMetadataTime(value any) error {
	if err := claudeMetadataString(value, 128); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, value.(string)); err != nil {
		return errors.New("Claude metadata timestamp is invalid")
	}
	return nil
}
func claudeRemove(object map[string]any, keys ...string) {
	for _, key := range keys {
		delete(object, key)
	}
}
func claudeCloneObject(object map[string]any) map[string]any {
	if object == nil {
		return nil
	}
	return claudeClone(object).(map[string]any)
}
func claudeClone(value any) any {
	switch value := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range value {
			out[key] = claudeClone(item)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = claudeClone(item)
		}
		return out
	default:
		return value
	}
}

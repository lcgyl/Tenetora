package codexintegration

import (
	"encoding/json"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const NativeConfigFormat = "tenetora-go-codex-managed-config-v1"
const MarketplaceID = "tenetora-local"

type nativeConfigProjection struct {
	Format string         `json:"format"`
	Data   map[string]any `json:"data"`
}

var nativeConfigPaths = map[string][]string{
	"source_type": {"marketplaces", MarketplaceID, "source_type"},
	"source":      {"marketplaces", MarketplaceID, "source"},
	"enabled":     {"plugins", PluginID, "enabled"},
}

func configObject(parent map[string]any, key string) (map[string]any, bool, error) {
	value, present := parent[key]
	if !present {
		return nil, false, nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false, ErrConfig
	}
	return object, true, nil
}

func configScalar(name string, value any) bool {
	if name == "enabled" {
		_, ok := value.(bool)
		return ok
	}
	text, ok := value.(string)
	return ok && text != "" && len(text) <= 16*1024 && !strings.ContainsAny(text, "\x00\r\n")
}

// SplitNativeConfig describes only our three scalar registration leaves.
// Peer metadata, unknown fields in our own rows and all hooks/opaque approvals
// remain foreign. Content equality grants no ownership or permission to apply.
func SplitNativeConfig(raw []byte) (managedJSON []byte, foreignSHA string, err error) {
	root, err := DecodeConfig(raw)
	if err != nil {
		return nil, "", err
	}
	managed := map[string]any{}
	for name, path := range nativeConfigPaths {
		parent, present, err := configObject(root, path[0])
		if err != nil {
			return nil, "", err
		}
		if !present {
			continue
		}
		row, present, err := configObject(parent, path[1])
		if err != nil {
			return nil, "", err
		}
		if !present {
			continue
		}
		if value, found := row[path[2]]; found {
			if !configScalar(name, value) {
				return nil, "", ErrConfig
			}
			managed[name] = value
			delete(row, path[2])
		}
	}
	// These empty containers have no remaining foreign input. Peers (including
	// empty peer rows) and unknown values in our own rows are never pruned.
	for _, path := range [][]string{{"marketplaces", MarketplaceID}, {"plugins", PluginID}} {
		parent, _, _ := configObject(root, path[0])
		if parent == nil {
			continue
		}
		if row, ok := parent[path[1]].(map[string]any); ok && len(row) == 0 {
			delete(parent, path[1])
		}
		if len(parent) == 0 {
			delete(root, path[0])
		}
	}
	foreign, err := EncodeConfig(root)
	if err != nil {
		return nil, "", err
	}
	projection, err := json.Marshal(nativeConfigProjection{NativeConfigFormat, managed})
	if err != nil {
		return nil, "", ErrConfig
	}
	return projection, contentSHA(foreign), nil
}

func nativeConfigDesired(raw []byte) (map[string]any, error) {
	var value nativeConfigProjection
	if len(raw) == 0 || len(raw) > MaxConfigBytes || strictjson.Decode(raw, &value) != nil || value.Format != NativeConfigFormat || value.Data == nil {
		return nil, ErrConfig
	}
	for name, field := range value.Data {
		if _, supported := nativeConfigPaths[name]; !supported || !configScalar(name, field) {
			return nil, ErrConfig
		}
	}
	return value.Data, nil
}

// NativeConfigForSource renders content only. It never adds approval/hash
// fields; callers must authenticate the selected source and actual Before.
func NativeConfigForSource(source string) ([]byte, error) {
	if !configScalar("source", source) {
		return nil, ErrConfig
	}
	return json.Marshal(nativeConfigProjection{NativeConfigFormat, map[string]any{"source_type": "local", "source": source, "enabled": true}})
}

// Package governance inspects authored project governance independently of
// execution authority. A valid product manifest is ownership/layout metadata,
// never a review decision, verification receipt or permission to mutate files.
package governance

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Canonical = ".tenetora"
const Legacy = ".harness"

type Manifest struct {
	ProjectID                         string
	DefaultsVersion                   int
	MigrationClass, SourceFingerprint string
	// Keep unknown authored metadata available to the future writer. Parsing
	// must not erase fields simply because this runtime does not consume them.
	Fields map[string]json.RawMessage
}

func exactInt(fields map[string]json.RawMessage, key string, wanted int) bool {
	var value int
	return json.Unmarshal(fields[key], &value) == nil && value == wanted
}
func exactString(fields map[string]json.RawMessage, key, wanted string) bool {
	var value string
	return json.Unmarshal(fields[key], &value) == nil && value == wanted
}
func ParseManifest(raw []byte) (Manifest, error) {
	value := Manifest{}
	if err := strictjson.Decode(raw, &value.Fields); err != nil || value.Fields == nil {
		return value, errors.New("missing or invalid governance manifest")
	}
	if !exactInt(value.Fields, "schema_version", 1) || !exactInt(value.Fields, "layout_version", 1) || !exactString(value.Fields, "product", "tenetora") || !exactString(value.Fields, "layout", Canonical) {
		return value, errors.New("unsupported governance manifest schema, product or layout")
	}
	if json.Unmarshal(value.Fields["project_id"], &value.ProjectID) != nil || strings.TrimSpace(value.ProjectID) == "" {
		return value, errors.New("manifest project identity is missing")
	}
	var ownership map[string]json.RawMessage
	if strictjson.Decode(value.Fields["ownership"], &ownership) != nil || ownership == nil || !exactString(ownership, "ecosystem", "tenetora") {
		return value, errors.New("manifest ownership ecosystem is invalid")
	}
	if raw, ok := value.Fields["defaults_version"]; ok && string(raw) != "null" {
		if json.Unmarshal(raw, &value.DefaultsVersion) != nil || value.DefaultsVersion < 1 {
			return value, errors.New("manifest default-pack revision is invalid")
		}
	}
	var migration map[string]json.RawMessage
	if raw, ok := value.Fields["migration"]; ok && string(raw) != "null" && strictjson.Decode(raw, &migration) == nil {
		_ = json.Unmarshal(migration["classification"], &value.MigrationClass)
		_ = json.Unmarshal(migration["source_fingerprint"], &value.SourceFingerprint)
	}
	return value, nil
}

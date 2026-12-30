package nativeinstall

import (
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Control records have a fixed field set; only protocol-declared optional
// proof slots may be null. Scalar identity fields keep exact non-null names.
func decodeStoreControl(raw []byte, destination any, nullable map[string]bool, fields ...string) error {
	var object map[string]json.RawMessage
	if err := strictjson.Decode(raw, &object); err != nil {
		return err
	}
	if object == nil || len(object) != len(fields) {
		return errors.New("native store control has missing or unknown fields")
	}
	for _, name := range fields {
		v, ok := object[name]
		if !ok || string(v) == "null" && !nullable[name] {
			return errors.New("native store control requires exact non-null identity fields")
		}
	}
	return strictjson.Decode(raw, destination)
}

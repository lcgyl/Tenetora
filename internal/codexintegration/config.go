package codexintegration

import (
	"errors"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

const MaxConfigBytes = 4 * 1024 * 1024

// ErrConfig deliberately excludes raw parser diagnostics: a user TOML document
// may contain credentials. No configuration observation grants install/trust.
var ErrConfig = errors.New("Codex configuration cannot be projected safely")

// DecodeConfig is the shared semantic TOML boundary used by installation and
// query-only projection. It returns fresh values and does not filter peers,
// credentials, trust or feature fields; the caller owns that explicit policy.
// Nil/empty input is an absent/empty document, never an existing-file proof.
func DecodeConfig(raw []byte) (map[string]any, error) {
	if len(raw) > MaxConfigBytes || !utf8.Valid(raw) {
		return nil, ErrConfig
	}
	value := map[string]any{}
	if err := toml.Unmarshal(raw, &value); err != nil {
		return nil, ErrConfig
	}
	return value, nil
}

// EncodeConfig is intended for a caller's private query projection. Actual
// user config updates use MergeNativeConfig's lossless managed-leaf patching.
func EncodeConfig(value map[string]any) ([]byte, error) {
	raw, err := toml.Marshal(value)
	if err != nil || len(raw) > MaxConfigBytes {
		return nil, ErrConfig
	}
	if _, err := DecodeConfig(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

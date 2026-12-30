package codexassessment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

var ErrProjection = errors.New("legacy Codex sections cannot be projected without changing unrelated configuration")

// RegistrationProjection binds the assessed exact config bytes to a closed
// section list. The resulting bytes still require a retained publication input.
type RegistrationProjection struct {
	ConfigSHA256 string     `json:"config_sha256"`
	SectionKeys  [][]string `json:"section_keys"`
}

func (p RegistrationProjection) Apply(raw []byte) ([]byte, error) {
	sum := sha256.Sum256(raw)
	if len(raw) > MaxConfigBytes || !utf8.Valid(raw) || hex.EncodeToString(sum[:]) != p.ConfigSHA256 ||
		len(p.SectionKeys) == 0 || len(p.SectionKeys) > 2048 {
		return nil, ErrProjection
	}
	sections, err := parseSections(string(raw))
	if err != nil {
		return nil, ErrProjection
	}
	expected := map[string]any{}
	if toml.Unmarshal(raw, &expected) != nil {
		return nil, ErrProjection
	}
	wanted := make(map[string][]string, len(p.SectionKeys))
	marketplace := []string{"marketplaces", legacyMarketplace}
	for _, key := range p.SectionKeys {
		name := strings.Join(key, "\x00")
		closed := slices.Equal(key, marketplace) || slices.Equal(key, []string{"plugins", legacyPlugin}) ||
			len(key) == 3 && key[0] == "hooks" && key[1] == "state" &&
				strings.HasPrefix(key[2], legacyHookPrefix) && managedHook(strings.TrimPrefix(key[2], legacyHookPrefix))
		if !closed || wanted[name] != nil {
			return nil, ErrProjection
		}
		wanted[name] = key
	}
	if wanted[strings.Join(marketplace, "\x00")] == nil {
		return nil, ErrProjection
	}
	var projected bytes.Buffer
	offset := 0
	for _, section := range sections {
		name := strings.Join(section.key, "\x00")
		key := wanted[name]
		if key == nil {
			continue
		}
		if section.array || !slices.Equal(section.key, key) {
			return nil, ErrProjection
		}
		projected.Write(raw[offset:section.start])
		offset = section.end
		delete(wanted, name)
		removeSection(expected, key)
	}
	if len(wanted) != 0 {
		return nil, ErrProjection
	}
	projected.Write(raw[offset:])
	actual := map[string]any{}
	if toml.Unmarshal(projected.Bytes(), &actual) != nil || !reflect.DeepEqual(expected, actual) {
		return nil, ErrProjection
	}
	return projected.Bytes(), nil
}

func removeSection(root map[string]any, key []string) {
	if len(key) == 1 {
		delete(root, key[0])
		return
	}
	child, ok := root[key[0]].(map[string]any)
	if !ok {
		return
	}
	removeSection(child, key[1:])
	if len(child) == 0 {
		delete(root, key[0])
	}
}

package environmentstatus

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// Codex0.167.2 -c splits dotted key paths; quoted key segments are retained
// as different names instead of addressing the original TOML key. Do not
// confuse TOML document parsing with this SDK CLI key-path contract.
func codexSourceOverrideName(name string) bool {
	return safeCodexQueryName(name) && !strings.Contains(name, ".")
}
func codexSourceOverride(name, source string) (string, error) {
	reject := func(reason string) (string, error) {
		return "", fmt.Errorf("%w: Codex SDK source override %s", safeio.ErrChanged, reason)
	}
	if !codexSourceOverrideName(name) {
		return reject("cannot express this marketplace name")
	}
	if source == "" || !utf8.ValidString(source) {
		return reject("has an invalid source value")
	}
	control := false
	for _, c := range source {
		if unicode.IsControl(c) && c != '\t' {
			control = true
		}
	}
	var value string
	switch {
	case !control && !strings.Contains(source, "'"):
		value = "'" + source + "'"
	case !control && !strings.Contains(source, "'''") && !strings.HasPrefix(source, "'") && !strings.HasSuffix(source, "'"):
		value = "'''" + source + "'''"
	default:
		raw, err := json.Marshal(source)
		if err != nil {
			return reject("cannot encode this source value")
		}
		value = string(raw)
	}
	expression := "marketplaces." + name + ".source=" + value
	// Round-trip only this one field. This cannot select source ownership or
	// authorize any feature, plugin enablement, Hook/hash or trust override.
	decoded, err := codexintegration.DecodeConfig([]byte(expression))
	if err != nil || len(decoded) != 1 {
		return reject("cannot encode this source value")
	}
	markets, ok := decoded["marketplaces"].(map[string]any)
	if !ok || len(markets) != 1 {
		return reject("changed the marketplace namespace")
	}
	market, ok := markets[name].(map[string]any)
	if !ok || len(market) != 1 || market["source"] != source {
		return reject("changed the selected source value")
	}
	return expression, nil
}

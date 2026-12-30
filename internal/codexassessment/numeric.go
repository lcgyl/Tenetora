package codexassessment

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
)

// The frozen marker deduplicates str(json.loads(value)), not numeric equality
// or raw JSON spelling. Preserve int/float identities and their string aliases.
// Numeric work is bounded by the existing ownership-document byte limit;
// integers need no arbitrary-precision conversion and floats remain binary64.
func fingerprintIdentity(item any) (string, bool) {
	switch value := item.(type) {
	case string:
		return value, true
	case bool:
		if value {
			return "True", true
		}
		return "False", true
	case nil:
		return "None", true
	case json.Number:
		raw := value.String()
		if raw == "" || len(raw) > 1024*1024 {
			return "", false
		}
		if !strings.ContainsAny(raw, ".eE") {
			if strings.TrimPrefix(raw, "-") == "0" {
				return "0", true
			}
			return raw, true
		}
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) || math.IsNaN(parsed) {
			return "", false
		}
		if math.IsInf(parsed, 1) {
			return "inf", true
		}
		if math.IsInf(parsed, -1) {
			return "-inf", true
		}
		scientific := strconv.FormatFloat(parsed, 'e', -1, 64)
		separator := strings.LastIndexByte(scientific, 'e')
		exponent, err := strconv.Atoi(scientific[separator+1:])
		if err != nil {
			return "", false
		}
		// Python repr uses scientific notation outside this decimal-exponent
		// interval. A fixed integral float still carries .0, unlike an integer.
		if exponent < -4 || exponent >= 16 {
			return scientific, true
		}
		fixed := strconv.FormatFloat(parsed, 'f', -1, 64)
		if !strings.ContainsRune(fixed, '.') {
			fixed += ".0"
		}
		return fixed, true
	default:
		return "", false // Compound marker values are not supported fingerprints.
	}
}

// Package findingack manages explicit, expiring attention acknowledgements.
// An acknowledgement is ordinary project data, never execution authority.
package findingack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"strings"
)

const Path = ".tenetora/state/go-v1/finding-acknowledgements.json"
const LockPath = ".tenetora/state/go-v1/.finding-acknowledgements.lock"
const Format = "tenetora-go-finding-acknowledgements-v1"
const MaxRecords = 500

type Remediation struct {
	Command              string `json:"command"`
	Description          string `json:"description"`
	SafeToAutoApply      bool   `json:"safe_to_auto_apply"`
	RequiresConfirmation bool   `json:"requires_confirmation"`
}
type Record struct {
	FindingID   string `json:"finding_id"`
	Fingerprint string `json:"fingerprint"`
	Code        string `json:"code"`
	Tool        string `json:"tool"`
	Scope       string `json:"scope"`
	Reason      string `json:"reason"`
	OwnerID     string `json:"owner_id"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
}
type Finding struct {
	FindingID       string      `json:"finding_id"`
	Fingerprint     string      `json:"fingerprint"`
	Code            string      `json:"code"`
	Severity        string      `json:"severity"`
	Tool            string      `json:"tool"`
	Scope           string      `json:"scope"`
	AffectsHealth   bool        `json:"affects_health"`
	Summary         string      `json:"summary"`
	Evidence        []string    `json:"evidence"`
	Remediation     Remediation `json:"remediation"`
	Acknowledgeable bool        `json:"acknowledgeable"`
	Acknowledged    bool        `json:"acknowledged"`
	Acknowledgement *Record     `json:"acknowledgement"`
}

var componentPattern = lazypattern.New(`[^a-z0-9-]+`)

func component(value string) string {
	value = componentPattern.ReplaceAllString(strings.ToLower(value), "-")
	value = strings.Trim(value, "-")
	if value == "" {
		value = "unknown"
	}
	if len(value) > 48 {
		value = value[:48]
	}
	return value
}
func Identify(value Finding) Finding {
	raw, _ := json.Marshal(struct {
		Version  int      `json:"version"`
		Code     string   `json:"code"`
		Severity string   `json:"severity"`
		Tool     string   `json:"tool"`
		Scope    string   `json:"scope"`
		Evidence []string `json:"evidence"`
	}{1, value.Code, value.Severity, value.Tool, value.Scope, value.Evidence})
	sum := sha256.Sum256(raw)
	value.Fingerprint = hex.EncodeToString(sum[:])
	value.FindingID = "tnfg-" + component(value.Code) + "-" + component(value.Tool) + "-" + component(value.Scope) + "-" + value.Fingerprint[:12]
	value.Acknowledgeable = value.Severity == "attention" && value.AffectsHealth
	value.Acknowledged = false
	value.Acknowledgement = nil
	return value
}

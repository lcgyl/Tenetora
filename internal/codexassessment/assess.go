// Package codexassessment observes the bounded legacy Codex registration.
// It never installs, repairs, writes a cache/config, or returns old trust values.
package codexassessment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const legacyMarketplace = "agent-harness-local"
const legacyPlugin = "agent-harness@agent-harness-local"
const legacyHookPrefix = legacyPlugin + ":hooks/hooks.json:"
const MaxConfigBytes = 4 * 1024 * 1024

var semver = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)

// All observation roots are caller-supplied. No environment/home lookup or
// implicit source/package discovery occurs inside this package.
type Options struct {
	UserHome, CodexHome, TenetoraHome, ConfigPath string
}

type Assessment struct {
	Status            string     `json:"status"`
	Code              string     `json:"code"`
	Reason            string     `json:"reason,omitempty"`
	ConfigPath        string     `json:"config_path"`
	MarketplaceSource string     `json:"marketplace_source,omitempty"`
	Sections          []string   `json:"sections"`
	SectionKeys       [][]string `json:"section_keys"`
	OwnershipEvidence []string   `json:"ownership_evidence"`
	LegacyCaches      []string   `json:"legacy_caches"`
	BackupRoot        string     `json:"backup_root,omitempty"`
	ConfigSHA256      string     `json:"config_sha256,omitempty"`
	ReadOnly          bool       `json:"read_only"`
	Applied           bool       `json:"applied"`
}

func (a Assessment) Recoverable() bool { return a.Status == "recoverable" }

func metadata(value string) string {
	if !utf8.ValidString(value) || textpolicy.ContainsCredential(value) || strings.ContainsAny(value, "\r\n\x00") {
		return "<redacted>"
	}
	return value
}

func Assess(ctx context.Context, options Options) (Assessment, error) {
	result := Assessment{Status: "blocked", ConfigPath: "config.toml", Sections: []string{}, SectionKeys: [][]string{}, OwnershipEvidence: []string{}, LegacyCaches: []string{}, ReadOnly: true}
	block := func(code, reason string) (Assessment, error) {
		result.Status, result.Code, result.Reason = "blocked", code, reason
		return result, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	user, err := absolutePath(options.UserHome)
	if err != nil {
		return result, err
	}
	codex, err := absolutePath(options.CodexHome)
	if err != nil {
		return result, err
	}
	canonical, err := absolutePath(options.TenetoraHome)
	if err != nil {
		return result, err
	}
	config := options.ConfigPath
	if config == "" {
		config = filepath.Join(codex, "config.toml")
	}
	if _, err := absolutePath(config); err != nil {
		return result, err
	}
	config, err = safePath(config)
	if err != nil {
		return block("unsafe-config-path", "Codex configuration path is redirected or unavailable.")
	}
	original, err := readFile(config, MaxConfigBytes)
	if os.IsNotExist(err) {
		result.Status, result.Code, result.Reason = "not-needed", "config-missing", "Codex config.toml is missing."
		return result, ctx.Err()
	}
	if err != nil {
		return block("config-unavailable", "Codex config.toml is not a readable bounded ordinary file.")
	}
	if !utf8.Valid(original) {
		return block("config-encoding", "Codex config.toml is not valid UTF-8.")
	}
	sum := sha256.Sum256(original)
	result.ConfigSHA256 = hex.EncodeToString(sum[:])
	sections, err := parseSections(string(original))
	if err != nil {
		return block("section-bound", "Codex section inventory exceeds the bounded scanner capability.")
	}
	matching := func(key ...string) []section {
		found := []section{}
		for _, value := range sections {
			if slices.Equal(value.key, key) {
				found = append(found, value)
			}
		}
		return found
	}
	marketplaces := matching("marketplaces", legacyMarketplace)
	if len(marketplaces) > 1 || len(marketplaces) == 1 && marketplaces[0].array {
		return block("ambiguous-marketplace", "Legacy marketplace section is duplicated or uses an array table.")
	}
	if len(marketplaces) == 0 {
		result.Status, result.Code, result.Reason = "not-needed", "no-legacy-marketplace", "No legacy Agent Harness marketplace registration."
		return result, ctx.Err()
	}
	source, ok := marketplaceSource(marketplaces[0])
	if !ok {
		return block("unsupported-marketplace-source", "Legacy marketplace source is missing, ambiguous or unsupported.")
	}
	user, err = safePath(user)
	if err != nil {
		return block("unsafe-user-home", "Selected user home is redirected or unavailable.")
	}
	legacy, err := safePath(filepath.Join(user, ".agent-harness"))
	if err != nil {
		return block("unsafe-legacy-home", "Default legacy home is redirected or unavailable.")
	}
	if source == "~" {
		source = user
	} else if strings.HasPrefix(source, "~/") {
		source = filepath.Join(user, source[2:])
	}
	source, err = safePath(source)
	if err != nil || filepath.Dir(source) != filepath.Join(legacy, "releases") || !semver.MatchString(filepath.Base(source)) {
		result.MarketplaceSource = "<unrecognized-source>"
		return block("foreign-marketplace-source", "Legacy marketplace source is outside the default managed release home.")
	}
	version := filepath.Base(source)
	result.MarketplaceSource = "legacy-releases/" + metadata(version)
	if managedPayload(source, "") {
		result.OwnershipEvidence = append(result.OwnershipEvidence, "managed-legacy-marketplace-source")
	}
	caches, err := cacheCandidates(ctx, codex, version)
	if err != nil {
		return block("cache-observation-unavailable", "Legacy cache inventory could not be observed within its bound.")
	}
	canonicalCodex, codexErr := safePath(codex)
	for _, cache := range caches {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if managedPayload(cache, "") {
			result.OwnershipEvidence = append(result.OwnershipEvidence, "managed-legacy-plugin-cache")
			relative, err := filepath.Rel(canonicalCodex, cache)
			if codexErr == nil && err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				result.LegacyCaches = append(result.LegacyCaches, metadata(filepath.ToSlash(relative)))
			}
		}
	}
	if _, err := os.Lstat(source); os.IsNotExist(err) {
		if canonical, err = safePath(canonical); err == nil {
			result.OwnershipEvidence = append(result.OwnershipEvidence, migrationEvidence(source, legacy, canonical)...)
		}
	}
	result.OwnershipEvidence = distinct(result.OwnershipEvidence)
	if len(result.OwnershipEvidence) == 0 {
		return block("ownership-unproven", "Legacy ownership cannot be proven from managed payload, cache or migration evidence.")
	}
	selected := []section{marketplaces[0]}
	plugins := matching("plugins", legacyPlugin)
	if len(plugins) > 1 || len(plugins) == 1 && plugins[0].array {
		return block("ambiguous-plugin", "Legacy plugin section is duplicated or uses an array table.")
	}
	if len(plugins) == 1 {
		selected = append(selected, plugins[0])
	}
	for _, value := range sections {
		if len(value.key) != 3 || value.key[0] != "hooks" || value.key[1] != "state" || !strings.HasPrefix(value.key[2], legacyHookPrefix) {
			continue
		}
		if value.array || len(matching(value.key...)) > 1 {
			return block("ambiguous-hook-trust", "Legacy Hook trust section is duplicated or uses an array table.")
		}
		if !managedHook(strings.TrimPrefix(value.key[2], legacyHookPrefix)) {
			return block("unexpected-hook-trust", "Unexpected legacy Hook trust key requires manual review.")
		}
		selected = append(selected, value)
	}
	for _, value := range selected {
		result.Sections = append(result.Sections, strings.Join(value.key, "."))
		result.SectionKeys = append(result.SectionKeys, append([]string{}, value.key...))
	}
	result.Status, result.Code, result.Reason = "recoverable", "managed-legacy-registration", "Legacy registration is owned; application and installation are separate operations."
	result.BackupRoot = "backups/codex-registration"
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// A config digest is advisory input identity, not permission to apply it later.
	current, err := readFile(config, MaxConfigBytes)
	if err != nil || !slices.Equal(current, original) {
		return block("config-changed", "Codex config.toml changed during read-only assessment.")
	}
	return result, nil
}

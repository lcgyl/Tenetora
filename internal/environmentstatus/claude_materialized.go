package environmentstatus

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/claudeintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

func claudeString(fields map[string]json.RawMessage, key string) (string, bool) {
	raw, present := fields[key]
	var value string
	if !present || strings.TrimSpace(string(raw)) == "null" || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

func claudeEnabled(fields map[string]json.RawMessage) (bool, bool) {
	raw, present := fields["enabled"]
	var value bool
	if !present || strings.TrimSpace(string(raw)) == "null" || json.Unmarshal(raw, &value) != nil {
		return false, false
	}
	return value, true
}

// claudeCacheRoot binds the inventory to the selected SDK user home. A matching
// resource at another home's cache cannot borrow this profile's enablement.
func claudeCacheRoot(raw, home, user string) (string, bool) {
	if !filepath.IsAbs(raw) {
		return "", false
	}
	selected, err := installregistry.NormalizePath(raw, user)
	if err != nil {
		return "", false
	}
	cache, err := installregistry.NormalizePath(filepath.Join(home, "plugins/cache/tenetora-local/tenetora"), user)
	if err != nil {
		return "", false
	}
	relative, err := filepath.Rel(cache, selected)
	return selected, err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

// Claude plugin inventory is an authoritative user-profile enablement fact,
// not Codex hook-hash approval. Exact generated content and skill versions still
// have to match this verified runtime before that enablement can be active.
// This observer never installs, edits, adopts ownership, or grants deletion.
func describeMaterializedClaude(ctx context.Context, row *ToolInstall, home string, options Options, current Runtime) {
	row.HookMode, row.RuntimeState = "native-plugin", "unverified"
	row.HooksState, row.ActivationState = "unknown", "unknown"
	if row.Scope != "global" {
		row.PluginState, row.RuntimeState, row.HookMode = "scope-unsupported", "skills-only", "skills-only"
		return
	}
	// Global locators use the caller's cwd. The SDK interprets an exact current
	// metadata snapshot; it must not initialize or repair the actual user profile.
	var err error
	home, err = installregistry.NormalizePath(home, options.Homes.UserHome)
	if err != nil {
		row.PluginState, row.HooksState, row.RuntimeState = "conflict", "source-mismatch", "inactive"
		return
	}
	if options.Environment["TENETORA_NATIVE_PLUGINS"] == "0" {
		row.PluginState, row.RegistrationState = "query-disabled", "query-disabled"
		return
	}
	if !row.CommandAvailable {
		row.PluginState, row.RegistrationState = "cli-unavailable", "cli-unavailable"
		return
	}
	if _, statErr := os.Lstat(home); os.IsNotExist(statErr) {
		row.PluginState, row.RegistrationState, row.HooksState = "missing", "missing", "missing"
		row.RuntimeState, row.DegradedReason = "inactive", "claude-empty-profile-not-queried"
		return
	}
	raw, query := queryClaudeMetadataSnapshot(ctx, home, options, row.Command)
	row.PluginState, row.RegistrationState = query, query
	if query != "present" {
		return
	}
	entries, err := pluginEntries(raw, "claude")
	if err != nil {
		row.PluginState, row.RegistrationState = "invalid", "invalid"
		return
	}
	selected := []map[string]json.RawMessage{}
	legacy, legacyEnabled, legacyUnknown := false, false, false
	for _, entry := range entries {
		if entry == nil {
			row.PluginState, row.RegistrationState = "invalid", "invalid"
			return
		}
		id := stringField(entry, "id", "pluginId")
		scope := stringField(entry, "scope")
		if id == "agent-harness@agent-harness-local" && scope == "user" {
			legacy = true
			enabled, known := claudeEnabled(entry)
			legacyEnabled = legacyEnabled || enabled && known
			legacyUnknown = legacyUnknown || !known
		}
		if id != claudeintegration.PluginID {
			continue
		}
		declaredScope, scopeValid := claudeString(entry, "scope")
		if !scopeValid || declaredScope != "user" && declaredScope != "project" && declaredScope != "local" {
			row.PluginState, row.RegistrationState, row.HooksState = "invalid", "invalid", "invalid-scope"
			return
		}
		if declaredScope == "user" {
			selected = append(selected, entry)
		}
	}
	if len(selected) > 1 {
		row.PluginState, row.RegistrationState, row.HooksState, row.RuntimeState = "conflict", "conflict", "activation-conflict", "duplicate-hook-runtime"
		return
	}
	if len(selected) == 0 {
		row.PluginState, row.RegistrationState, row.HooksState, row.RuntimeState = "missing", "missing", "missing", "inactive"
		if legacy {
			row.PluginState, row.HooksState, row.RuntimeState = "legacy", "legacy", "legacy-inactive"
			row.DegradedReason = "legacy-registration-present"
		}
		return
	}
	entry := selected[0]
	version := stringField(entry, "version")
	row.Mode, row.PluginState, row.RegistrationState = "native-plugin", "present", "present"
	row.Source = SourceBinding{Platform: "claude", Scope: "global", Kind: "native-plugin", Version: safeMetadata(version), Present: true}
	cache, ok := claudeCacheRoot(stringField(entry, "installPath", "installedPath"), home, options.Homes.UserHome)
	if !ok {
		row.PluginState, row.HooksState, row.RuntimeState = "conflict", "source-mismatch", "inactive"
		return
	}
	root := cache
	if folder, exists := entry["readFromFolder"]; exists && strings.TrimSpace(string(folder)) != "null" {
		var path string
		if json.Unmarshal(folder, &path) != nil || !filepath.IsAbs(path) {
			row.PluginState, row.HooksState, row.RuntimeState = "conflict", "source-mismatch", "inactive"
			return
		}
		root, err = installregistry.NormalizePath(path, options.Homes.UserHome)
		if err != nil {
			row.PluginState, row.HooksState, row.RuntimeState = "conflict", "source-mismatch", "inactive"
			return
		}
	}
	row.Path, row.Source.Locator = root, root
	if current.Status != "verified" {
		row.HooksState, row.DegradedReason = "runtime-unavailable", "native-runtime-unverified"
		return
	}
	if !versionPattern.MatchString(version) || version != current.Version {
		row.PluginState, row.HooksState, row.RuntimeState = "stale", "version-mismatch", "inactive"
		return
	}
	if folder, exists := entry["folderVersion"]; exists && strings.TrimSpace(string(folder)) != "null" {
		var observed string
		if json.Unmarshal(folder, &observed) != nil || observed != version {
			row.PluginState, row.HooksState, row.RuntimeState = "stale", "version-mismatch", "inactive"
			return
		}
	}
	plugin, pe := readAbsolute(filepath.Join(root, ".claude-plugin/plugin.json"), options.Homes.UserHome, 64*1024)
	marketplace, me := readAbsolute(filepath.Join(root, ".claude-plugin/marketplace.json"), options.Homes.UserHome, 64*1024)
	hooks, he := readAbsolute(filepath.Join(root, "hooks/hooks-claude.json"), options.Homes.UserHome, 512*1024)
	if pe != nil || me != nil || he != nil {
		row.PluginState, row.HooksState, row.RuntimeState = "conflict", "invalid", "inactive"
		return
	}
	// Claude also discovers this conventional path. It is deliberately absent
	// from our explicit hooks-claude.json package; retain and report an extra
	// source rather than declaring the combined plugin canonical or deleting it.
	if _, extraErr := readAbsolute(filepath.Join(root, "hooks/hooks.json"), options.Homes.UserHome, 512*1024); !absent(extraErr) {
		row.PluginState, row.HooksState, row.RuntimeState = "conflict", "activation-conflict", "inactive"
		return
	}
	if claudeintegration.ValidateResources(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256, plugin, marketplace, hooks) != nil {
		row.PluginState, row.HooksState, row.RuntimeState = "stale", "source-mismatch", "inactive"
		return
	}
	row.InstallRoot = filepath.Join(root, "skills")
	row.Skills, row.State, row.PackageFingerprint = skillPackage(row.InstallRoot, options.Homes.UserHome)
	for i := range row.Skills {
		if row.Skills[i].State == "ok" && row.Skills[i].Version != current.Version {
			row.Skills[i].State = "stale"
			if row.State == "ok" {
				row.State = "stale"
			}
		}
	}
	row.PackageFingerprint = sourceDigest(row.PackageFingerprint, current.Version, row.State)
	row.Source.Fingerprint = sourceDigest("claude-materialized-v1", home, cache, root, version, digest(plugin), digest(marketplace), digest(hooks), row.PackageFingerprint, options.Homes.RuntimeHome, current.ManifestSHA256, current.SourceSHA256)
	row.Source.Canonical = true
	row.HooksState = "present"
	enabled, known := claudeEnabled(entry)
	if !known {
		row.ActivationState, row.RuntimeState, row.DegradedReason = "unknown", "unverified", "plugin-enabled-state-invalid"
		return
	}
	row.ActivationState, row.RuntimeState = "disabled", "inactive"
	if !enabled {
		return
	}
	row.ActivationState = "enabled"
	if legacyEnabled {
		row.HooksState, row.RuntimeState, row.DegradedReason = "activation-conflict", "duplicate-hook-runtime", "legacy-registration-also-enabled"
		return
	}
	if legacyUnknown {
		row.RuntimeState, row.DegradedReason = "unverified", "legacy-enabled-state-unavailable"
		return
	}
	if legacy {
		row.DegradedReason = "legacy-registration-also-present"
	}
	if row.State != "ok" {
		row.DegradedReason = "lifecycle-package-" + row.State
		return
	}
	row.Source.Trusted, row.RuntimeState = true, "active"
}

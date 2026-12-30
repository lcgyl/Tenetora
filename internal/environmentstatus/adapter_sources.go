package environmentstatus

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func skillPackage(base, user string) ([]SkillInstall, string, string) {
	values := []SkillInstall{}
	state := "ok"
	parts := []string{base}
	present := 0
	conflict, stale := false, false
	for _, name := range tenetora.LifecycleSkills() {
		value := skill(filepath.Join(base, name), name, user)
		values = append(values, value)
		if value.State != "missing" {
			present++
		}
		conflict = conflict || value.State == "conflict" || value.State == "unreadable"
		stale = stale || value.State == "stale"
		parts = append(parts, value.Name, value.Path, value.State, value.Version, value.Fingerprint)
	}
	switch {
	case conflict:
		state = "conflict"
	case present < len(values):
		state = "incomplete"
		if present == 0 {
			state = "missing"
		}
	case stale:
		state = "stale"
	}
	return values, state, digest([]byte(strings.Join(parts, "\n")))
}
func pluginIdentity(entry map[string]json.RawMessage, id, name, market string) bool {
	return stringField(entry, "id", "pluginId") == id || stringField(entry, "name") == name && stringField(entry, "marketplace", "marketplaceName") == market
}
func zcodeActivation(home string, options Options) string {
	paths := []string{filepath.Join(home, "cli/config.json"), filepath.Join(home, "config.json")}
	if explicit := options.Environment["ZCODE_CONFIG"]; explicit != "" {
		paths = []string{explicit}
	}
	saw, invalid, matched, enabled := false, false, false, false
	for _, path := range paths {
		raw, err := readAbsolute(path, options.Homes.UserHome, 1024*1024)
		if absent(err) {
			continue
		}
		saw = true
		if err != nil {
			invalid = true
			continue
		}
		var fields map[string]json.RawMessage
		if strictjson.Decode(raw, &fields) != nil {
			invalid = true
			continue
		}
		registries := []json.RawMessage{fields["enabledPlugins"]}
		var plugins map[string]json.RawMessage
		if json.Unmarshal(fields["plugins"], &plugins) == nil && plugins != nil {
			if value, exists := plugins["enabled"]; exists && bytes.Equal(bytes.TrimSpace(value), []byte("false")) {
				return "disabled"
			}
			registries = append(registries, plugins["enabledPlugins"])
		}
		for _, raw := range registries {
			var flags map[string]json.RawMessage
			if json.Unmarshal(raw, &flags) != nil {
				continue
			}
			for key, value := range flags {
				if key == "tenetora" || strings.HasPrefix(key, "tenetora@") {
					matched = true
					var active bool
					if json.Unmarshal(value, &active) == nil && active {
						enabled = true
					}
				}
			}
		}
	}
	if enabled {
		return "enabled"
	}
	if matched {
		return "disabled"
	}
	if invalid {
		return "config-invalid"
	}
	if saw {
		return "not-configured"
	}
	return "unknown"
}
func processHookCommands(raw []byte, home, platform string) bool {
	var payload map[string]json.RawMessage
	if strictjson.Decode(raw, &payload) != nil {
		return false
	}
	var hooks map[string][]map[string]json.RawMessage
	if json.Unmarshal(payload["hooks"], &hooks) != nil || len(hooks) == 0 {
		return false
	}
	found := false
	for _, groups := range hooks {
		for _, group := range groups {
			var entries []map[string]json.RawMessage
			if json.Unmarshal(group["hooks"], &entries) != nil {
				return false
			}
			for _, entry := range entries {
				if stringField(entry, "type") != "process" {
					return false
				}
				var args []string
				var timeout int
				if json.Unmarshal(entry["args"], &args) != nil || json.Unmarshal(entry["timeoutMs"], &timeout) != nil || timeout <= 0 {
					return false
				}
				quoted := []string{}
				for _, part := range append([]string{stringField(entry, "command")}, args...) {
					encoded, _ := json.Marshal(part)
					quoted = append(quoted, string(encoded))
				}
				if !nativeCommand(strings.Join(quoted, " "), home, platform) {
					return false
				}
				found = true
			}
		}
	}
	return found
}
func describeZCode(row *ToolInstall, home string, options Options, runtime Runtime) {
	row.Mode = "native-plugin"
	row.HookMode = "native-plugin"
	row.PluginState = "missing"
	row.RegistrationState = "missing"
	row.RuntimeState = "inactive"
	row.HooksState = "missing"
	row.ActivationState = zcodeActivation(home, options)
	raw, err := readAbsolute(filepath.Join(home, "cli/plugins/installed_plugins.json"), options.Homes.UserHome, 1024*1024)
	if absent(err) {
		return
	}
	if err != nil {
		row.PluginState = "unreadable"
		row.RegistrationState = "unreadable"
		return
	}
	var payload map[string]json.RawMessage
	if strictjson.Decode(raw, &payload) != nil {
		row.PluginState = "conflict"
		return
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(payload["plugins"], &entries) != nil || entries == nil || len(entries) > 256 {
		row.PluginState = "conflict"
		return
	}
	current := []map[string]json.RawMessage{}
	legacy := false
	for _, entry := range entries {
		if pluginIdentity(entry, "agent-harness@agent-harness-local", "agent-harness", "agent-harness-local") {
			legacy = true
		}
		if pluginIdentity(entry, "tenetora@tenetora-local", "tenetora", "tenetora-local") {
			current = append(current, entry)
		}
	}
	if legacy {
		row.PluginState = "conflict"
		row.RegistrationState = "legacy-present"
		row.RuntimeState = "legacy-inactive"
		row.HooksState = "legacy-registration"
		return
	}
	if len(current) > 1 {
		row.PluginState = "conflict"
		row.RuntimeState = "duplicate-hook-runtime"
		return
	}
	if len(current) == 0 {
		return
	}
	entry := current[0]
	pluginRoot := stringField(entry, "installPath", "installedPath")
	if pluginRoot == "" {
		version := stringField(entry, "version")
		if !versionPattern.MatchString(version) {
			row.PluginState = "conflict"
			return
		}
		cache := envPath(options.Environment, "ZCODE_PLUGIN_HOME", filepath.Join(home, "cli/plugins/cache"), options.Homes.UserHome)
		pluginRoot = filepath.Join(cache, "tenetora-local/tenetora", version)
	}
	row.Path = pluginRoot
	row.RegistrationState = "present"
	manifest, mErr := readAbsolute(filepath.Join(pluginRoot, ".zcode-plugin/plugin.json"), options.Homes.UserHome, 64*1024)
	hooks, hErr := readAbsolute(filepath.Join(pluginRoot, "hooks/hooks.json"), options.Homes.UserHome, 512*1024)
	if mErr != nil || hErr != nil {
		row.PluginState = "conflict"
		return
	}
	var fields map[string]json.RawMessage
	if strictjson.Decode(manifest, &fields) != nil || stringField(fields, "name") != "tenetora" {
		row.PluginState = "conflict"
		return
	}
	version := stringField(fields, "version")
	row.Source = SourceBinding{Platform: "zcode", Scope: row.Scope, Kind: "native-plugin", Present: true, Version: safeMetadata(version), Fingerprint: sourceDigest(pluginRoot, version, digest(manifest), digest(hooks), options.Homes.RuntimeHome, runtime.ManifestSHA256), Locator: pluginRoot}
	row.Skills, row.State, row.PackageFingerprint = skillPackage(filepath.Join(pluginRoot, "skills"), options.Homes.UserHome)
	currentHooks := processHookCommands(hooks, options.Homes.RuntimeHome, "zcode")
	row.Source.Canonical = currentHooks && runtime.Status == "verified" && version == runtime.Version
	row.Source.Trusted = row.Source.Canonical && row.ActivationState == "enabled"
	row.PluginState = "stale"
	row.HooksState = "legacy-or-invalid"
	row.RuntimeState = "legacy-inactive"
	if row.Source.Canonical {
		row.PluginState = "ok"
		row.HooksState = "present"
		row.RuntimeState = "needs-trust-review"
		if row.Source.Trusted && row.State == "ok" {
			row.RuntimeState = "active"
		}
	}
}
func describeDSH(row ToolInstall, profile string, options Options, current Runtime) ToolInstall {
	return inspectDSHProfile(row, profile, options, current)
}

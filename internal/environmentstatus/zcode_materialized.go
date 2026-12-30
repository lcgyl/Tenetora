package environmentstatus

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

func zcodePath(raw string, options Options) (string, error) {
	if !filepath.IsAbs(raw) && !strings.HasPrefix(raw, "~") {
		raw = options.Root + string(filepath.Separator) + raw
	}
	return installregistry.NormalizePath(raw, options.Homes.UserHome)
}
func zcodeSDKHome(options Options) (string, error) {
	raw := envPath(options.Environment, "ZCODE_STORAGE_DIR", filepath.Join(options.Homes.UserHome, ".zcode"), options.Homes.UserHome)
	return installregistry.NormalizePath(raw, options.Homes.UserHome)
}
func zcodeBool(fields map[string]json.RawMessage, key string) (bool, bool) {
	raw, present := fields[key]
	var value bool
	if !present || strings.TrimSpace(string(raw)) == "null" || json.Unmarshal(raw, &value) != nil {
		return false, false
	}
	return value, true
}
func zcodeHookInventory(entry map[string]json.RawMessage, root string, options Options) (string, int) {
	defs, err := zcodeintegration.ExpectedDefinitions(options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil {
		return "contract-unavailable", 0
	}
	var details []map[string]json.RawMessage
	if json.Unmarshal(entry["hookDetails"], &details) != nil || details == nil || len(details) > 64 {
		return "unavailable", 0
	}
	unsupported := map[string]bool{}
	var diagnostics []map[string]json.RawMessage
	if raw, present := entry["diagnostics"]; present {
		if json.Unmarshal(raw, &diagnostics) != nil {
			return "invalid", 0
		}
		for _, d := range diagnostics {
			if stringField(d, "severity") == "error" {
				return "invalid", 0
			}
			if stringField(d, "code") == "plugin_hook_unsupported_event" {
				const prefix = "Plugin hook event is not supported by this ZCode runtime: "
				message := stringField(d, "message")
				if strings.HasPrefix(message, prefix) {
					unsupported[strings.TrimPrefix(message, prefix)] = true
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, h := range details {
		var args []string
		if json.Unmarshal(h["args"], &args) != nil || len(args) < 2 {
			return "invalid", 0
		}
		key := stringField(h, "event") + "/" + args[1]
		if seen[key] {
			return "duplicate", 0
		}
		var expected *zcodeintegration.Definition
		for i := range defs {
			if defs[i].Event+"/"+defs[i].Mode == key {
				expected = &defs[i]
				break
			}
		}
		if expected == nil || stringField(h, "type") != "process" || stringField(h, "command") != expected.Command || !reflect.DeepEqual(args, expected.Args) {
			return "source-mismatch", 0
		}
		var timeout int
		if json.Unmarshal(h["timeoutMs"], &timeout) != nil || timeout != expected.TimeoutMS {
			return "source-mismatch", 0
		}
		if stringField(h, "matcher") != expected.Matcher {
			return "source-mismatch", 0
		}
		source, err := zcodePath(stringField(h, "sourcePath"), options)
		if err != nil || source != filepath.Join(root, "hooks/hooks.json") {
			return "source-mismatch", 0
		}
		runnable, known := zcodeBool(h, "runnable")
		if !known || !runnable {
			return "not-runnable", 0
		}
		seen[key] = true
	}
	partial := false
	for _, d := range defs {
		if seen[d.Event+"/"+d.Mode] {
			continue
		}
		if !unsupported[d.Event] {
			return "incomplete", len(seen)
		}
		if d.Mode != "subagent-start" && d.Mode != "subagent-stop" {
			return "unsupported-required-event", len(seen)
		}
		partial = true
	}
	if partial {
		return "partial", len(seen)
	}
	return "complete", len(seen)
}

// Registration/source bytes, SDK approval, SDK-supported declarations and
// callback observations are distinct. This observer never writes plugin data.
func describeMaterializedZCode(ctx context.Context, row *ToolInstall, home string, options Options, current Runtime) {
	row.Mode, row.HookMode = "native-plugin", "zcode-native-process"
	row.PluginState, row.RegistrationState, row.HooksState = "missing", "missing", "missing"
	row.ActivationState, row.RuntimeState = "unknown", "inactive"
	row.Source = SourceBinding{Platform: "zcode", Scope: row.Scope, Kind: "native-plugin"}
	if row.Scope != "global" {
		row.PluginState, row.RuntimeState, row.HookMode = "scope-unsupported", "skills-only", "skills-only"
		return
	}
	home, err := zcodePath(home, options)
	if err != nil {
		row.PluginState, row.HooksState = "conflict", "source-mismatch"
		return
	}
	raw, err := readAbsolute(filepath.Join(home, "cli/plugins/installed_plugins.json"), options.Homes.UserHome, 1024*1024)
	if absent(err) {
		return
	}
	if err != nil {
		row.PluginState, row.RegistrationState = "state-unreadable", "unreadable"
		return
	}
	_, registeredEntries, err := decodeZCodeQueryRegistry(raw)
	if err != nil {
		row.PluginState, row.RegistrationState = "invalid", "invalid"
		return
	}
	currentEntries := []map[string]json.RawMessage{}
	legacy := false
	for _, entry := range registeredEntries {
		id := stringField(entry, "id")
		if id == "agent-harness@agent-harness-local" {
			legacy = true
		}
		if id == zcodeintegration.PluginID && stringField(entry, "scope") == "user" {
			currentEntries = append(currentEntries, entry)
		}
	}
	if len(currentEntries) > 1 {
		row.PluginState, row.HooksState, row.RuntimeState = "conflict", "activation-conflict", "duplicate-hook-runtime"
		return
	}
	if len(currentEntries) == 0 {
		if legacy {
			row.PluginState, row.HooksState, row.RuntimeState = "legacy", "legacy-registration", "legacy-inactive"
		}
		return
	}
	registered := currentEntries[0]
	version := stringField(registered, "version")
	root, err := zcodePath(stringField(registered, "installPath"), options)
	if err != nil || !filepath.IsAbs(stringField(registered, "installPath")) {
		row.PluginState, row.HooksState = "conflict", "source-mismatch"
		return
	}
	row.Path, row.RegistrationState = ""+root, "present"
	row.Source.Present, row.Source.Locator, row.Source.Version = true, root, safeMetadata(version)
	plugin, pe := readAbsolute(filepath.Join(root, ".zcode-plugin/plugin.json"), options.Homes.UserHome, 64*1024)
	hooks, he := readAbsolute(filepath.Join(root, "hooks/hooks.json"), options.Homes.UserHome, 512*1024)
	if pe != nil || he != nil {
		row.PluginState, row.HooksState = "conflict", "source-mismatch"
		return
	}
	row.Source.Fingerprint = sourceDigest("zcode-native-v1", home, root, version, digest(plugin), digest(hooks), current.ManifestSHA256, current.SourceSHA256)
	if current.Status != "verified" {
		row.PluginState, row.HooksState, row.RuntimeState = "present", "runtime-unavailable", "unverified"
		return
	}
	if !versionPattern.MatchString(version) || version != current.Version || zcodeintegration.ValidateResources(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256, plugin, hooks) != nil {
		row.PluginState, row.HooksState = "stale", "source-mismatch"
		return
	}
	row.Skills, row.State, row.PackageFingerprint = skillPackage(filepath.Join(root, "skills"), options.Homes.UserHome)
	for i := range row.Skills {
		if row.Skills[i].State == "ok" && row.Skills[i].Version != current.Version {
			row.Skills[i].State = "stale"
			if row.State == "ok" {
				row.State = "stale"
			}
		}
	}
	row.Source.Fingerprint = sourceDigest(row.Source.Fingerprint, row.PackageFingerprint, row.State)
	row.Source.Canonical, row.PluginState, row.HooksState, row.RuntimeState = true, "present", "configured", "unverified"
	sdkHome, err := zcodeSDKHome(options)
	if err != nil || sdkHome != home {
		row.DegradedReason = "zcode-sdk-storage-home-mismatch"
		return
	}
	entries, query := ZCodeInventory(ctx, home, options)
	if query != "present" {
		row.DegradedReason = "zcode-sdk-inventory-" + query
		return
	}
	selected := []map[string]json.RawMessage{}
	legacyEnabled := false
	for _, e := range entries {
		if stringField(e, "id") == zcodeintegration.PluginID {
			selected = append(selected, e)
		}
		if stringField(e, "id") == "agent-harness@agent-harness-local" {
			enabled, known := zcodeBool(e, "enabled")
			legacyEnabled = legacyEnabled || enabled || !known
		}
	}
	if len(selected) > 1 || legacyEnabled {
		row.HooksState, row.RuntimeState, row.DegradedReason = "activation-conflict", "duplicate-hook-runtime", "zcode-sdk-source-conflict"
		return
	}
	if len(selected) != 1 {
		row.DegradedReason = "zcode-sdk-registration-unverified"
		return
	}
	entry := selected[0]
	sdkRoot, e1 := zcodePath(stringField(entry, "rootPath"), options)
	manifest, e2 := zcodePath(stringField(entry, "manifestPath"), options)
	dataPath, e3 := zcodePath(stringField(entry, "dataPath"), options)
	if e1 != nil || e2 != nil || e3 != nil || sdkRoot != root || manifest != filepath.Join(root, ".zcode-plugin/plugin.json") || dataPath != filepath.Join(home, "cli/plugins/data", zcodeintegration.PluginID) || stringField(entry, "version") != version {
		row.HooksState, row.DegradedReason = "source-mismatch", "zcode-sdk-source-mismatch"
		return
	}
	enabled, known := zcodeBool(entry, "enabled")
	if !known {
		row.DegradedReason = "zcode-sdk-enabled-state-invalid"
		return
	}
	if !enabled {
		row.ActivationState, row.RuntimeState = "disabled", "inactive"
		return
	}
	row.ActivationState = "enabled"
	inventory, _ := zcodeHookInventory(entry, root, options)
	if inventory != "complete" && inventory != "partial" {
		row.HooksState, row.DegradedReason = "unverified", "zcode-sdk-hooks-"+inventory
		return
	}
	if row.State != "ok" {
		row.DegradedReason = "lifecycle-package-" + row.State
		return
	}
	row.Source.Trusted = true
	row.HooksState, row.RuntimeState = "present", "active"
	if inventory == "partial" {
		row.HooksState, row.RuntimeState, row.DegradedReason = "partial", "active-partial", "zcode-sdk-subagent-hooks-unsupported"
	} else if legacy {
		row.DegradedReason = "legacy-registration-retained"
	}
}

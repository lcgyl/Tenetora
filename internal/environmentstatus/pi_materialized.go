package environmentstatus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/piintegration"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func piSelectedSourceHome(options Options, scope string) (string, error) {
	path := filepath.Join(options.Homes.UserHome, ".pi/agent")
	if scope == "project" {
		path = filepath.Join(options.Root, ".pi")
	} else {
		path = envPath(options.Environment, "PI_CODING_AGENT_DIR", path, options.Homes.UserHome)
	}
	if scope == "project" && !filepath.IsAbs(path) && !strings.HasPrefix(path, "~") {
		path = options.Root + string(filepath.Separator) + path
	}
	return installregistry.NormalizePath(path, options.Homes.UserHome)
}

// Pi's settings are not an extension inventory. Nonempty paths/packages need
// the actual loader to resolve globs, exclusions and redirects; no TS or
// package source is imported or executed by this observer.
func piSettingsState(home, user string) (string, []byte) {
	raw, err := readAbsolute(filepath.Join(home, "settings.json"), user, 512*1024)
	if absent(err) {
		return "default", nil
	}
	if err != nil {
		return "unavailable", nil
	}
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil || fields == nil {
		return "invalid", raw
	}
	for _, key := range []string{"extensions", "packages"} {
		if value, present := fields[key]; present {
			var list []json.RawMessage
			if json.Unmarshal(value, &list) != nil || list == nil {
				return "invalid", raw
			}
			if key == "extensions" {
				var paths []string
				if json.Unmarshal(value, &paths) != nil {
					return "invalid", raw
				}
			}
			if len(list) > 0 {
				return "unresolved", raw
			}
		}
	}
	return "default", raw
}

// Only the SDK's immediate *.ts and */index.ts auto-load locations are
// inspected. Extra Tenetora-family sources are configuration ambiguity, not
// permission to remove another extension or declare its execution observed.
func piAdditionalSources(home, selected, user string) ([]string, bool) {
	directory := filepath.Join(home, "extensions")
	f, err := os.Open(directory)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	entries, err := f.ReadDir(129)
	if err != nil && len(entries) == 0 {
		return nil, false
	}
	if len(entries) > 128 {
		return nil, false
	}
	peers := []string{}
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		if entry.IsDir() {
			path = filepath.Join(path, "index.ts")
		} else if !strings.HasSuffix(entry.Name(), ".ts") {
			continue
		}
		if path == selected {
			continue
		}
		raw, err := readAbsolute(path, user, 1024*1024)
		if absent(err) {
			continue
		}
		if err != nil {
			return nil, false
		}
		marker, ok := jsStringDeclaration(string(raw), "TENETORA_MARKER")
		if ok && (marker == piintegration.Marker || marker == "tenetora-pi-runtime-adapter" || marker == "agent-harness-pi-runtime-adapter") {
			peers = append(peers, path+":"+digest(raw))
		}
	}
	sort.Strings(peers)
	return peers, true
}

// Current resource bytes identify a configured source only. Global auto-load
// is a directory contract, not a claim that this SDK invocation loaded it;
// project approval and actual callback observations are separate facts.
func describeMaterializedPi(row *ToolInstall, home string, options Options, current Runtime) {
	row.Mode, row.HookMode = "runtime-adapter", "pi-native-extension"
	row.PluginState, row.RegistrationState, row.HooksState = "missing", "missing", "missing"
	row.ActivationState, row.RuntimeState = "unknown", "inactive"
	row.Source = SourceBinding{Platform: "pi", Scope: row.Scope, Kind: "runtime-adapter"}
	row.MaximumCapability = "ACTIVE_PARTIAL"
	row.Delegation.PlatformSupport, row.Delegation.SupportBasis, row.Delegation.DispatchLabel = "unknown", "host-dependent", "host-dependent"
	row.Delegation.Modes = []string{}
	expectedHome, err := piSelectedSourceHome(options, row.Scope)
	if row.Scope == "project" && !filepath.IsAbs(home) && !strings.HasPrefix(home, "~") {
		home = options.Root + string(filepath.Separator) + home
	}
	selected, homeErr := installregistry.NormalizePath(home, options.Homes.UserHome)
	if err != nil || homeErr != nil || selected != expectedHome {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "pi-sdk-source-home-mismatch"
		return
	}
	path := filepath.Join(selected, "extensions/tenetora.ts")
	row.Path = path
	raw, err := readAbsolute(path, options.Homes.UserHome, 1024*1024)
	if absent(err) {
		return
	}
	row.Source.Present, row.Source.Locator = true, path
	if err != nil {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "pi-source-unreadable"
		return
	}
	row.PluginState, row.RegistrationState = "present", "configured"
	row.Source.Fingerprint = sourceTupleFingerprint([]byte("pi-native-source-v1"), []byte(path), raw, []byte(options.Homes.RuntimeHome), []byte(current.ManifestSHA256), []byte(current.SourceSHA256))
	version, versionOK := jsStringDeclaration(string(raw), "TENETORA_VERSION")
	if versionOK && versionPattern.MatchString(version) {
		row.Source.Version = version
	}
	marker, _ := jsStringDeclaration(string(raw), "TENETORA_MARKER")
	if marker != piintegration.Marker {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "pi-source-marker-invalid"
		if marker == "tenetora-pi-runtime-adapter" || marker == "agent-harness-pi-runtime-adapter" {
			row.PluginState, row.HooksState, row.RuntimeState, row.DegradedReason = "legacy", "legacy-runner", "legacy-inactive", "legacy-hook-runner"
		}
		return
	}
	if current.Status != "verified" {
		row.RuntimeState, row.HooksState, row.DegradedReason = "unverified", "runtime-unavailable", "native-runtime-unverified"
		return
	}
	if piintegration.ValidateResource(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256, raw) != nil {
		row.PluginState, row.HooksState, row.DegradedReason = "stale", "source-mismatch", "pi-native-resource-mismatch"
		return
	}
	row.Source.Canonical = true
	row.RegistrationState, row.ActivationState, row.HooksState, row.RuntimeState = "auto-load-configured", "auto-load-configured", "configured", "unverified"
	row.DegradedReason = "pi-loader-invocation-unverified"
	settings, settingsRaw := piSettingsState(selected, options.Homes.UserHome)
	row.Source.Fingerprint = sourceDigest(row.Source.Fingerprint, digest(settingsRaw))
	if settings != "default" {
		row.ActivationState = "unknown"
		row.DegradedReason = "pi-settings-" + settings
		return
	}
	peers, complete := piAdditionalSources(selected, path, options.Homes.UserHome)
	if !complete {
		row.ActivationState, row.DegradedReason = "unknown", "pi-extension-inventory-unavailable"
		return
	}
	if len(peers) > 0 {
		row.ActivationState, row.HooksState, row.DegradedReason = "unknown", "activation-conflict", "pi-multiple-configured-sources"
		row.Source.Fingerprint = sourceDigest(append([]string{row.Source.Fingerprint}, peers...)...)
		return
	}
	if row.Scope == "project" {
		row.ActivationState, row.DegradedReason = "unknown", "pi-project-approval-unavailable"
	}
	// Neither auto-load configuration nor a later observation is SDK approval.
	// Source.Trusted deliberately remains false in both scopes.
}

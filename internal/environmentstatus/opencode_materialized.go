package environmentstatus

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/opencodeintegration"
)

func openCodeSDKHome(options Options, scope string) (string, error) {
	home := filepath.Join(options.Root, ".opencode")
	if scope == "global" {
		base := envPath(options.Environment, "XDG_CONFIG_HOME", filepath.Join(options.Homes.UserHome, ".config"), options.Homes.UserHome)
		home = envPath(options.Environment, "OPENCODE_CONFIG_DIR", filepath.Join(base, "opencode"), options.Homes.UserHome)
	}
	if scope == "project" && !filepath.IsAbs(home) && !strings.HasPrefix(home, "~") {
		home = filepath.Join(options.Root, home)
	}
	return installregistry.NormalizePath(home, options.Homes.UserHome)
}

// Both singular and plural plugin directories are SDK auto-load locations.
// This is a bounded inventory of Tenetora-family sources, never a JS import.
func openCodeSourcePeers(home, selected, user string) ([]string, bool) {
	peers := []string{}
	for _, directory := range []string{"plugin", "plugins"} {
		base := filepath.Join(home, directory)
		if !ordinaryDirectory(base, user) {
			if _, err := os.Lstat(base); os.IsNotExist(err) {
				continue
			}
			return nil, false
		}
		file, err := os.Open(base)
		if err != nil {
			return nil, false
		}
		entries, err := file.ReadDir(129)
		file.Close()
		if len(entries) > 128 || err != nil && !errors.Is(err, io.EOF) {
			return nil, false
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".js") && !strings.HasSuffix(name, ".ts") {
				continue
			}
			path := filepath.Join(base, name)
			if path == selected {
				continue
			}
			raw, err := readAbsolute(path, user, 1024*1024)
			if err != nil {
				return nil, false
			}
			marker, _ := jsStringDeclaration(string(raw), "TENETORA_MARKER")
			family := strings.TrimSuffix(strings.TrimSuffix(name, ".js"), ".ts")
			if marker == opencodeintegration.Marker || marker == "tenetora-runtime-adapter" || marker == "agent-harness-runtime-adapter" || family == "tenetora" || family == "agent-harness" {
				peers = append(peers, path+":"+digest(raw))
			}
		}
	}
	sort.Strings(peers)
	return peers, true
}

func describeMaterializedOpenCode(row *ToolInstall, home string, options Options, current Runtime) {
	row.Mode, row.HookMode = "runtime-adapter", "opencode-native-plugin"
	row.PluginState, row.HooksState, row.RegistrationState = "missing", "missing", "missing"
	row.RuntimeState, row.ActivationState = "inactive", "unknown"
	row.MaximumCapability = "ACTIVE_PARTIAL"
	row.Delegation.PlatformSupport, row.Delegation.SupportBasis, row.Delegation.DispatchLabel = "unknown", "host-dependent", "host-dependent"
	row.Delegation.Modes = []string{}
	row.Source = SourceBinding{Platform: "opencode", Scope: row.Scope, Kind: "runtime-adapter"}
	expected, err := openCodeSDKHome(options, row.Scope)
	if row.Scope == "project" && !filepath.IsAbs(home) && !strings.HasPrefix(home, "~") {
		home = filepath.Join(options.Root, home)
	}
	selected, homeErr := installregistry.NormalizePath(home, options.Homes.UserHome)
	if err != nil || homeErr != nil || selected != expected {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "opencode-sdk-source-home-mismatch"
		return
	}
	path := filepath.Join(selected, "plugins/tenetora.js")
	row.Path = path
	raw, err := readAbsolute(path, options.Homes.UserHome, 1024*1024)
	if absent(err) {
		peers, complete := openCodeSourcePeers(selected, path, options.Homes.UserHome)
		if !complete {
			row.PluginState, row.HooksState, row.DegradedReason = "state-unreadable", "unverified", "opencode-plugin-inventory-unavailable"
			return
		}
		if len(peers) == 0 {
			return
		}
		row.Source.Present, row.Source.Locator = true, selected
		row.Source.Fingerprint = sourceDigest(append([]string{"opencode-alternate-sources-v1", selected}, peers...)...)
		row.PluginState, row.RegistrationState, row.HooksState, row.RuntimeState = "present", "configured", "activation-conflict", "unverified"
		row.DegradedReason = "opencode-alternate-configured-source"
		if len(peers) == 1 {
			row.HooksState = "unverified"
			// The digest suffix is the final colon, including on drive paths.
			if index := strings.LastIndex(peers[0], ":"); index > 0 {
				row.Path, row.Source.Locator = peers[0][:index], peers[0][:index]
				if strings.HasPrefix(filepath.Base(row.Path), "agent-harness.") {
					row.PluginState, row.HooksState, row.RuntimeState, row.DegradedReason = "legacy", "legacy-runner", "legacy-inactive", "legacy-hook-runner"
				}
			}
		}
		return
	}
	row.Source.Present, row.Source.Locator = true, path
	if err != nil {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "opencode-source-unreadable"
		return
	}
	row.Source.Fingerprint = sourceTupleFingerprint([]byte("opencode-native-source-v1"), []byte(path), raw, []byte(options.Homes.RuntimeHome), []byte(current.ManifestSHA256), []byte(current.SourceSHA256))
	version, _ := jsStringDeclaration(string(raw), "TENETORA_VERSION")
	if versionPattern.MatchString(version) {
		row.Source.Version = version
	}
	marker, _ := jsStringDeclaration(string(raw), "TENETORA_MARKER")
	if marker != opencodeintegration.Marker {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "opencode-source-marker-invalid"
		if marker == "tenetora-runtime-adapter" || marker == "agent-harness-runtime-adapter" {
			row.PluginState, row.HooksState, row.RuntimeState, row.DegradedReason = "legacy", "legacy-runner", "legacy-inactive", "legacy-hook-runner"
		}
		return
	}
	row.PluginState, row.RegistrationState, row.HooksState, row.RuntimeState = "present", "configured", "configured", "unverified"
	if current.Status != "verified" {
		row.HooksState, row.DegradedReason = "runtime-unavailable", "native-runtime-unverified"
		return
	}
	if opencodeintegration.ValidateResource(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256, raw) != nil {
		row.PluginState, row.HooksState, row.DegradedReason = "stale", "source-mismatch", "opencode-native-resource-mismatch"
		return
	}
	row.Skills, row.State, row.PackageFingerprint = skillPackage(filepath.Join(selected, "skills"), options.Homes.UserHome)
	for i := range row.Skills {
		if row.Skills[i].State == "ok" && row.Skills[i].Version != current.Version {
			row.Skills[i].State, row.State = "stale", "stale"
		}
	}
	row.Source.Fingerprint = sourceDigest(row.Source.Fingerprint, row.PackageFingerprint, row.State)
	row.Source.Canonical = true
	row.ActivationState, row.DegradedReason = "auto-load-configured", "opencode-loader-invocation-unverified"
	truthy := func(key string) bool {
		return options.Environment[key] == "1" || strings.EqualFold(options.Environment[key], "true")
	}
	if truthy("OPENCODE_PURE") || row.Scope == "project" && truthy("OPENCODE_DISABLE_PROJECT_CONFIG") {
		row.ActivationState, row.RuntimeState, row.DegradedReason = "disabled", "inactive", "opencode-invocation-disables-source"
		return
	}
	peers, complete := openCodeSourcePeers(selected, path, options.Homes.UserHome)
	if !complete {
		row.ActivationState, row.DegradedReason = "unknown", "opencode-plugin-inventory-unavailable"
		return
	}
	if len(peers) > 0 {
		row.HooksState, row.ActivationState, row.DegradedReason = "activation-conflict", "unknown", "opencode-multiple-configured-sources"
		row.Source.Fingerprint = sourceDigest(append([]string{row.Source.Fingerprint}, peers...)...)
		return
	}
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		config, err := readAbsolute(filepath.Join(selected, name), options.Homes.UserHome, 512*1024)
		if absent(err) {
			continue
		}
		row.Source.Fingerprint = sourceDigest(row.Source.Fingerprint, name, digest(config))
		row.ActivationState, row.DegradedReason = "unknown", "opencode-config-resolution-unverified"
		return
	}
	// Configuration, approval and execution are different facts. In particular,
	// --pure and other SDK invocation controls are not a source-file property.
	// Source.Trusted remains false, even after a callback observation.
}

package environmentstatus

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

// Configured Cursor definitions do not prove workspace approval or actual
// execution. In particular, global scope is not an approval credential.
func describeMaterializedCursor(row *ToolInstall, home string, options Options, current Runtime) {
	row.Mode, row.HookMode = "runtime-adapter", "cursor-native-hooks"
	row.PluginState, row.RegistrationState, row.HooksState = "missing", "missing", "missing"
	row.ActivationState, row.RuntimeState = "unknown", "inactive"
	row.Source = SourceBinding{Platform: "cursor", Scope: row.Scope, Kind: "runtime-adapter"}
	if row.Scope == "project" && !filepath.IsAbs(home) && !strings.HasPrefix(home, "~") {
		home = options.Root + string(filepath.Separator) + home
	}
	home, err := installregistry.NormalizePath(home, options.Homes.UserHome)
	if err != nil {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "cursor-config-path-unavailable"
		return
	}
	path := filepath.Join(home, "hooks.json")
	row.Path = path
	raw, err := readAbsolute(path, options.Homes.UserHome, 512*1024)
	if absent(err) {
		return
	}
	row.Source.Present = true
	row.Source.Locator = path
	if err != nil {
		row.PluginState, row.HooksState, row.DegradedReason = "conflict", "source-mismatch", "cursor-config-unreadable"
		return
	}
	row.PluginState, row.RegistrationState = "present", "configured"
	row.Source.Fingerprint = sourceTupleFingerprint([]byte("cursor-config-v1"), []byte(path), raw, []byte(options.Homes.RuntimeHome), []byte(current.ManifestSHA256), []byte(current.SourceSHA256))
	definitions, err := cursorintegration.ExpectedDefinitions(options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil {
		row.HooksState, row.DegradedReason = "source-mismatch", "cursor-definition-contract-unavailable"
		return
	}
	assessment := cursorintegration.AssessConfig(raw, definitions)
	if !assessment.Complete && assessment.NativeEntries == 0 {
		desired, err := cursorintegration.ExpectedHooks(options.Homes.RuntimeHome, runtime.GOOS)
		if err == nil {
			// A user-only document does not select a Tenetora runtime owner.
			// Use the installer merge parser to exclude malformed and unowned
			// Tenetora entries before treating it as ordinary configuration.
			if _, err := cursorintegration.MergeConfig(raw, desired, nil); err == nil {
				row.Source.Present, row.Source.Locator, row.Source.Fingerprint = false, "", ""
				row.PluginState, row.RegistrationState = "missing", "missing"
				return
			}
		}
	}
	if current.Status != "verified" {
		row.RuntimeState, row.HooksState, row.DegradedReason = "unverified", "runtime-unavailable", "native-runtime-unverified"
		return
	}
	if !assessment.Complete || !assessment.Canonical {
		row.PluginState, row.HooksState, row.DegradedReason = "stale", "source-mismatch", assessment.Reason
		if assessment.Reason == "cursor-duplicate-or-misplaced-native-hook" {
			row.HooksState = "activation-conflict"
		}
		return
	}
	row.Source.Canonical, row.Source.Version = true, current.Version
	row.HooksState, row.ActivationState, row.RuntimeState = "configured", "unknown", "unverified"
	row.DegradedReason = "cursor-workspace-approval-unavailable"
	// Source.Trusted stays false even if an optional observation is later read.
	// Byte identity grants neither config ownership nor replacement permission.
}

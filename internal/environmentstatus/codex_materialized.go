package environmentstatus

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

func codexMaterializedPayload(row *ToolInstall, options Options, current Runtime) bool {
	if row.Source.Kind != "native-plugin" {
		return row.Source.Canonical
	}
	plugin, pluginErr := readAbsolute(filepath.Join(row.Path, ".codex-plugin/plugin.json"), options.Homes.UserHome, 64*1024)
	marketplace, marketErr := readAbsolute(filepath.Join(row.Path, ".agents/plugins/marketplace.json"), options.Homes.UserHome, 64*1024)
	hooks, hooksErr := readAbsolute(filepath.Join(row.Path, "hooks/hooks.json"), options.Homes.UserHome, 512*1024)
	if pluginErr != nil || marketErr != nil || hooksErr != nil || current.Status != "verified" || row.Source.Version != current.Version || codexintegration.ValidateResources(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256, plugin, marketplace, hooks) != nil {
		row.Source.Canonical, row.Source.Trusted = false, false
		row.PluginState, row.HooksState, row.RuntimeState = "conflict", "source-mismatch", "inactive"
		return false
	}
	row.Source.Canonical = true
	return true
}

// All rows, including disabled ones, participate in completeness/trust. This
// consumer uses the same producer definitions as the generated hook resource.
func completeMaterializedCodex(row *ToolInstall, options Options, current Runtime, rows []map[string]json.RawMessage, queryStatus string) {
	knownPayload := codexMaterializedPayload(row, options, current)
	if queryStatus != "present" {
		row.Source.Trusted = false
		if row.Source.Canonical {
			row.RuntimeState = "unverified"
		}
		if row.DegradedReason == "" {
			row.DegradedReason = "hook-inventory-" + queryStatus
		}
		return
	}
	currentRows, legacy, projectRows := []map[string]json.RawMessage{}, []map[string]json.RawMessage{}, []map[string]json.RawMessage{}
	for _, entry := range rows {
		switch stringField(entry, "pluginId") {
		case codexintegration.PluginID:
			currentRows = append(currentRows, entry)
		case "agent-harness@agent-harness-local":
			if hookEnabled(entry) {
				legacy = append(legacy, entry)
			}
		case "":
			if stringField(entry, "source") == "project" && nativeCommand(stringField(entry, "command"), options.Homes.RuntimeHome, "codex") {
				projectRows = append(projectRows, entry)
			}
		}
	}
	if len(currentRows) > 0 && len(legacy) > 0 || len(currentRows) > 0 && len(projectRows) > 0 || len(legacy) > 0 && len(projectRows) > 0 {
		row.RuntimeState, row.HooksState, row.Source.Trusted = "duplicate-hook-runtime", "duplicate-hook-runtime", false
		return
	}
	if row.RuntimeState == "duplicate-hook-runtime" {
		return
	}
	if row.Scope == "project" && row.HookMode == "project-fallback" && len(projectRows) == 0 {
		row.Source.Canonical, row.Source.Trusted = false, false
		row.RuntimeState, row.HooksState = "inactive", "project-hook-inventory-missing"
		return // an unrelated project hook cannot enable global-source trust
	}
	if len(legacy) > 0 {
		row.RuntimeState, row.HooksState, row.Source.Trusted = "legacy-inactive", "legacy", false
		return
	}
	selected, kind, scope := currentRows, "native-hooks", "global"
	if len(projectRows) > 0 {
		selected, kind, scope = projectRows, "project-fallback", "project"
	}
	if len(selected) == 0 {
		row.Source.Trusted, row.HooksState, row.RuntimeState = false, "missing", "inactive"
		return
	}
	if row.PluginState == "conflict" && !knownPayload {
		row.Source.Trusted, row.RuntimeState = false, "inactive"
		return
	}
	expected, err := codexintegration.ExpectedDefinitions(options.Homes.RuntimeHome, runtime.GOOS)
	if err != nil || current.Status != "verified" {
		row.Source.Canonical, row.Source.Trusted, row.RuntimeState = false, false, "unverified"
		row.HooksState = "runtime-unavailable"
		return
	}
	sourcePath := filepath.Join(options.Root, ".codex/hooks.json")
	if kind == "native-hooks" {
		if row.Source.Kind == "native-plugin" {
			sourcePath = filepath.Join(row.Path, "hooks/hooks.json")
		} else {
			// Authoritative host inventory may remain available when the
			// separate plugin-list command is unsupported. Bind its source to
			// this selected Codex home; never borrow another home's trust.
			var pathErr error
			sourcePath, pathErr = installregistry.NormalizePath(stringField(selected[0], "sourcePath"), "")
			home, homeErr := installregistry.NormalizePath(toolHome("codex", "global", options.Root, options.Homes, options.Environment), "")
			relative, relErr := filepath.Rel(home, sourcePath)
			if pathErr != nil || homeErr != nil || relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				row.Source.Canonical, row.Source.Trusted, row.RuntimeState = false, false, "inactive"
				row.HooksState = "hook-source-path-mismatch"
				return
			}
		}
	}
	assessment := codexintegration.AssessInventory(selected, expected, runtime.GOOS, kind, sourcePath)
	if !assessment.Complete || !assessment.Canonical {
		row.Source.Canonical, row.Source.Trusted = false, false
		row.HooksState, row.RuntimeState = assessment.Reason, "inactive"
		return
	}
	// Definition and host hashes are independent input identities. Neither is
	// an approved hash or a substitute for the host's mutable trust decision.
	fingerprint := sourceDigest(kind, scope, assessment.DefinitionSHA256, assessment.HostSHA256, options.Homes.RuntimeHome, current.Version, current.ManifestSHA256)
	if knownPayload {
		fingerprint = sourceDigest(row.Source.Fingerprint, fingerprint)
	}
	row.Source = SourceBinding{Platform: "codex", Scope: scope, Kind: kind, Version: current.Version, Present: true, Canonical: true, Trusted: assessment.Trusted, Fingerprint: fingerprint, Locator: options.Homes.RuntimeHome}
	row.HookMode, row.HooksState = kind, "present"
	if assessment.Disabled || row.ActivationState == "disabled" && kind == "native-hooks" {
		row.Source.Trusted, row.RuntimeState, row.ActivationState = false, "inactive", "disabled"
		row.HooksState = "hook-disabled"
		return
	}
	row.RuntimeState, row.ActivationState = "needs-trust-review", "trust-required"
	if row.Source.Trusted {
		row.RuntimeState, row.ActivationState = "active", "enabled"
	}
}

func describeCodexProject(ctx context.Context, row *ToolInstall, options Options, current Runtime) {
	row.PluginState = "scope-unsupported" // native plugin remains user-scoped
	path := filepath.Join(options.Root, ".codex/hooks.json")
	raw, err := readAbsolute(path, options.Homes.UserHome, 512*1024)
	if absent(err) {
		return // project default is still skills-only
	}
	if err != nil || current.Status != "verified" {
		return
	}
	payload, err := codexintegration.Materialize(ctx, options.Homes.RuntimeHome)
	if err != nil {
		return
	}
	expected, err := codexintegration.ProjectFallback(payload)
	if err != nil || !codexintegration.MatchProjectDefinitions(raw, expected) {
		return // unrelated/old project configuration is not a native Go surface
	}
	row.HookMode, row.Mode = "project-fallback", "project-fallback"
	row.DegradedReason = "project-fallback-source-ownership-unknown"
	row.HooksState, row.RuntimeState = "present", "unverified"
	row.Path, row.RegistrationState = path, "observed-project-config"
	row.Source = SourceBinding{Platform: "codex", Scope: "project", Kind: "project-fallback", Version: payload.Version, Present: true, Canonical: true, Fingerprint: sourceDigest("project-fallback", digest(raw), payload.DefinitionSHA256, current.ManifestSHA256), Locator: options.Homes.RuntimeHome}
	rows, status := codexHookInventorySnapshot(ctx, options)
	completeMaterializedCodex(row, options, current, rows, status)
}

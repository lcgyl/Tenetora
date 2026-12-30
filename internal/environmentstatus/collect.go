package environmentstatus

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/findingack"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/project"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type contract struct {
	MaximumCapability     string                 `json:"maximum_capability"`
	RuntimeKind           string                 `json:"runtime_kind"`
	BothRuntimePreference string                 `json:"both_runtime_preference"`
	Delegation            DelegationCapabilities `json:"delegation"`
	Observation           bool                   `json:"observation"`
}

func contracts() (map[string]contract, error) {
	var document struct {
		SchemaVersion int                        `json:"schema_version"`
		Platforms     map[string]json.RawMessage `json:"platforms"`
	}
	if err := strictjson.Decode(tenetora.PlatformContractBytes(), &document); err != nil {
		return nil, err
	}
	if document.SchemaVersion != 1 || len(document.Platforms) != 8 {
		return nil, errors.New("platform contract unavailable")
	}
	result := map[string]contract{}
	for name, raw := range document.Platforms {
		var fields map[string]json.RawMessage
		if strictjson.Decode(raw, &fields) != nil {
			return nil, errors.New("invalid platform contract")
		}
		var value contract
		if json.Unmarshal(raw, &value) != nil {
			return nil, errors.New("invalid platform details")
		}
		result[name] = value
	}
	return result, nil
}

func ParseTools(raw string, root string, homes installregistry.Homes, environment map[string]string) ([]string, string, error) {
	platforms, err := contracts()
	if err != nil {
		return nil, "", err
	}
	requested := []string{}
	for _, part := range strings.Split(raw, ",") {
		if value := strings.TrimSpace(part); value != "" {
			requested = append(requested, value)
		}
	}
	if len(requested) == 0 {
		return nil, "", errors.New("no tool selected")
	}
	if slices.Contains(requested, "all") {
		values := []string{}
		for name := range platforms {
			values = append(values, name)
		}
		slices.Sort(values)
		return values, "explicit", nil
	}
	if slices.Contains(requested, "auto") {
		values := []string{"agents"}
		for name := range platforms {
			if name == "agents" {
				continue
			}
			if executable(name, environment) != "" || name == "claude" && executable("claude-code", environment) != "" || ordinaryDirectory(toolHome(name, "global", root, homes, environment), homes.UserHome) {
				values = append(values, name)
			}
		}
		slices.Sort(values)
		return values, "auto", nil
	}
	result := []string{}
	for _, name := range requested {
		if _, ok := platforms[name]; !ok {
			return nil, "", errors.New("unsupported tool selection")
		}
		if !slices.Contains(result, name) {
			result = append(result, name)
		}
	}
	return result, "explicit", nil
}
func Collect(ctx context.Context, options Options) (report Report, returned error) {
	ctx = EnsureSDKQueryScope(ctx)
	report = Report{Schema: Schema, QueryStatus: "error", Root: options.Root, Scope: options.Scope, Tools: []ToolInstall{}, Findings: []Finding{}, AuthorizationEligible: false, AcknowledgementState: AcknowledgementState{Status: "not-configured"}}
	defer func() {
		if err := SDKQueryRecovery(ctx); err != nil {
			report.QueryStatus = QueryRecoveryRequired
			returned = errors.Join(returned, err)
		}
	}()
	if err := SDKQueryRecovery(ctx); err != nil {
		report.QueryStatus = QueryRecoveryRequired
		return report, err
	}
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	if options.Now.IsZero() {
		return report, errors.New("status requires one observation clock")
	}
	if options.Scope == "" {
		options.Scope = "global"
	}
	if !slices.Contains([]string{"global", "project", "both"}, options.Scope) {
		return report, errors.New("invalid inspection scope")
	}
	homes, err := installregistry.ResolveHomes(installregistry.Config{UserHome: options.Homes.UserHome, OSUserHome: options.Homes.OSUserHome, RuntimeHome: options.Homes.RuntimeHome, RegistryHome: options.Homes.RegistryHome})
	if err != nil {
		return report, err
	}
	options.Homes = homes
	store, err := governance.OpenProjectRoot(options.Root)
	if err != nil {
		return report, err
	}
	root := store.Path()
	store.Close()
	options.Root = root
	report.Root = root
	inspected, inspectErr := project.Inspect(root)
	report.Status = inspected
	report.Scope = options.Scope
	report.ObservedAt = options.Now.UTC().Format(time.RFC3339Nano)
	report.Limitations = []string{"metadata-query-not-installation-or-execution-authority", "native-host-execution-is-a-separate-platform-gate", "missing-observation-does-not-prove-dispatch-unavailable"}
	if inspectErr != nil {
		report.Diagnostics = append(report.Diagnostics, "project-state-unavailable")
		addFinding(&report, "project-state-invalid", "blocking", "all", "project", "Project state is unreadable or invalid.", []string{"project-state=invalid"}, true)
	}
	if report.Governance == "missing" {
		addFinding(&report, "harness-missing", "blocking", "all", "project", "Shared governance is missing; initialize it in the project conversation.", []string{"governance=missing"}, true)
	}
	platforms, err := contracts()
	if err != nil {
		return report, err
	}
	raw := strings.Join(options.Tools, ",")
	if len(options.Tools) == 0 {
		raw = "auto"
	}
	selected, selection, err := ParseTools(raw, root, homes, options.Environment)
	if err != nil {
		return report, err
	}
	report.ToolSelection = selection
	report.Runtime = Runtime{Status: "missing", HostIntegrations: "not-inferred"}
	var runtimeResources installownership.Report
	var runtimeStore runtimeStoreSelection
	defer func() { _ = runtimeStore.close() }()
	defer func() { _ = runtimeResources.Close() }()
	if _, statErr := os.Lstat(homes.RuntimeHome); statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		report.Runtime.Status = "unavailable"
	}
	if info, err := os.Lstat(homes.RuntimeHome); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			report.Runtime.Status = "unsafe"
		} else {
			report.Runtime.Status = "unverified"
			runtimeStore, err = selectRuntimeStore(ctx, homes.RuntimeHome, &report.Runtime)
			if err != nil {
				return report, err
			}
			if !runtimeStore.applicable {
				runtimeResources, err = installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
				if err == nil && runtimeResources.RuntimeResourcesVerified && runtimeResources.Identity != nil && runtimeResources.Identity.SourceVerified && runtimeResources.Identity.CurrentPlatform {
					identity := runtimeResources.Identity
					report.Runtime = Runtime{Status: "verified", Version: identity.Version, ManifestSHA256: identity.ManifestSHA256, SourceSHA256: identity.SourceSHA256, HostIntegrations: "not-inferred"}
				}
			}
		}
	}
	scopes := []string{options.Scope}
	if options.Scope == "both" {
		scopes = []string{"global", "project"}
	}
	for _, name := range selected {
		for _, scope := range scopes {
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			row := describeTool(ctx, name, scope, platforms[name], options, report.Runtime)
			row.Relevant = selection == "explicit" || name == "agents" || row.CommandAvailable || row.State != "missing"
			report.Tools = append(report.Tools, row)
		}
	}
	applySourcePreferences(ctx, &report, platforms, options)
	projectSnapshots(ctx, &report, options)
	report.Upgrade = readUpgrade(options)
	assessRuntimeStore(&report)
	identified, ackState, ackErr := findingack.Apply(ctx, root, report.Findings, options.Now)
	report.Findings = identified
	report.AcknowledgementState = AcknowledgementState{Status: ackState.Status, Stored: ackState.Stored, Active: ackState.Active, Applied: ackState.Applied, Expired: ackState.Expired, Revision: ackState.Revision}
	if ackErr != nil {
		addFinding(&report, "finding-acknowledgements-invalid", "attention", "all", "project", "Finding acknowledgement data is invalid; no suppression was applied.", []string{"acknowledgements=invalid"}, true)
	}
	report.Health = HealthSummary(report)
	// Keep the original resource selection through collection. A fresh read
	// cannot replace the retained receipt/source/launcher witnesses used by the
	// runtime facts and dependent tool-source projections above.
	if runtimeStore.selected != nil {
		if err := runtimeStore.finish(ctx, &report.Runtime); err != nil {
			return report, err
		}
	} else if report.Runtime.Status == "verified" {
		current, checkErr := installownership.Revalidate(ctx, installownership.Options{Home: homes.RuntimeHome}, runtimeResources.Snapshot)
		_ = current.Close()
		if checkErr != nil {
			return report, checkErr
		}
	}
	if err := SDKQueryRecovery(ctx); err != nil {
		report.QueryStatus = QueryRecoveryRequired
		return report, err
	}
	report.QueryStatus = "ready"
	return report, ctx.Err()
}
func SelectSource(report Report, platform string) (SourceBinding, error) {
	candidates := []SourceBinding{}
	for _, row := range report.Tools {
		if row.Tool == platform && (row.RuntimeState == "duplicate-hook-runtime" || row.HooksState == "activation-conflict") {
			return SourceBinding{Platform: platform, Kind: "conflict"}, errors.New("runtime source selection is conflicting")
		}
	}
	for _, row := range report.Tools {
		if row.Tool == platform && row.Source.Present {
			candidates = append(candidates, row.Source)
		}
	}
	if len(candidates) == 0 {
		return SourceBinding{Platform: platform, Kind: "missing"}, errors.New("no current selected runtime source")
	}
	for _, candidate := range candidates {
		if candidate.Canonical && candidate.Trusted {
			return candidate, nil
		}
	}
	return candidates[0], nil
}
func readUpgrade(options Options) Upgrade {
	result := Upgrade{Status: "none"}
	raw, err := readAbsolute(filepath.Join(options.Homes.RuntimeHome, "state/upgrade-transaction.json"), options.Homes.UserHome, 32768)
	if absent(err) {
		return result
	}
	if err != nil {
		result.Status = "invalid"
		return result
	}
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil || fields == nil {
		result.Status = "invalid"
		return result
	}
	var status, stage, version string
	_ = json.Unmarshal(fields["status"], &status)
	_ = json.Unmarshal(fields["stage"], &stage)
	_ = json.Unmarshal(fields["target_version"], &version)
	if !slices.Contains([]string{"running", "completed", "rolled-back", "blocked", "failed"}, status) {
		result.Status = "invalid"
		return result
	}
	result = Upgrade{Status: status, Stage: safeMetadata(stage), TargetVersion: safeMetadata(version), Recoverable: slices.Contains([]string{"running", "rolled-back", "blocked"}, status), Legacy: true}
	return result
}

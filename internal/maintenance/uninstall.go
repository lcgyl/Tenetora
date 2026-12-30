package maintenance

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type UninstallOptions struct {
	Homes                    installregistry.Homes
	Project                  string
	Purge                    bool
	IncludeHostIntegrations  bool
	Environment              map[string]string
	expectedRuntimeDirectory string
	purgeBefore              *purgeState
	runtimeRemovalRecovery   bool
}

type UninstallReference struct {
	Project string `json:"project,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Kind    string `json:"kind"`
	Status  string `json:"status"`
}

type UninstallPlan struct {
	Status                  string                      `json:"status"`
	Operation               string                      `json:"operation"`
	Home                    string                      `json:"home"`
	Purge                   bool                        `json:"purge"`
	IncludeHostIntegrations bool                        `json:"include_host_integrations"`
	RuntimeVerified         bool                        `json:"runtime_verified"`
	ProjectDiscovery        string                      `json:"project_discovery"`
	Remove                  []string                    `json:"remove"`
	Preserved               []string                    `json:"preserved"`
	Blockers                []string                    `json:"blockers"`
	References              []UninstallReference        `json:"references"`
	Profiles                []clipath.ProfileRetirement `json:"profiles,omitempty"`
	detachableUnits         map[string]bool
	projects                []string
	globalRoot              string
}

func InspectUninstall(ctx context.Context, opts UninstallOptions) (UninstallPlan, error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return UninstallPlan{Status: "blocked"}, err
	}
	plan, err := inspectUninstall(ctx, opts, true)
	if err != nil || !opts.Purge || plan.Status != "planned" || len(plan.Remove) == 0 {
		return plan, err
	}
	store, err := safeio.OpenInput(plan.Remove[0])
	if err != nil {
		return plan, err
	}
	// Application selects the same inventory under the removal lease.
	_, _ = preparePlannedPurge(ctx, store, &plan)
	return plan, errors.Join(ctx.Err(), store.Close())
}

func inspectUninstall(ctx context.Context, opts UninstallOptions, preview bool) (plan UninstallPlan, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			plan.Status = "blocked"
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return plan, err
	}
	plan = UninstallPlan{Status: "planned", Operation: "uninstall", Home: opts.Homes.RuntimeHome, Purge: opts.Purge,
		IncludeHostIntegrations: opts.IncludeHostIntegrations,
		ProjectDiscovery:        "registered projects plus explicit project context",
		Remove:                  []string{}, Preserved: []string{}, Blockers: []string{}, References: []UninstallReference{}}
	if opts.Project != "" {
		var err error
		opts.Project, err = installregistry.CanonicalProjectPath(opts.Project, opts.Homes)
		if err != nil {
			return plan, err
		}
	}
	report, err := installownership.Inspect(ctx, installownership.Options{Home: opts.Homes.RuntimeHome})
	if err != nil {
		return plan, err
	}
	defer func() { returned = errors.Join(returned, report.Close()) }()
	plan.RuntimeVerified = report.RuntimeResourcesVerified
	if preview {
		operation, err := pendingRuntimeRemoval(ctx, report.Home)
		if err != nil {
			return plan, err
		}
		if operation != "" {
			plan.Status = "blocked"
			plan.Blockers = append(plan.Blockers, operation+" recovery is pending. Repeat the original confirmed command from a verified candidate.")
			return plan, nil
		}
	}
	if report.Layout == "ABSENT" {
		return plan, nil
	}
	recovering := opts.runtimeRemovalRecovery && !plan.RuntimeVerified
	store, err := safeio.OpenInput(report.Home)
	if err != nil {
		return plan, err
	}
	cleanupErr := requireNoPendingReleaseCleanup(ctx, store)
	if closeErr := store.Close(); closeErr != nil {
		return plan, errors.Join(cleanupErr, closeErr)
	}
	if errors.Is(cleanupErr, errPendingReleaseCleanup) {
		plan.Status = "blocked"
		plan.Blockers = append(plan.Blockers, cleanupErr.Error())
		return plan, nil
	}
	if cleanupErr != nil {
		return plan, cleanupErr
	}
	retiredPurge := opts.Purge && !plan.RuntimeVerified
	if !plan.RuntimeVerified && !retiredPurge && !recovering {
		plan.Blockers = append(plan.Blockers, "native runtime ownership could not be verified")
	}
	if retiredPurge && !recovering {
		store, err := safeio.OpenInput(report.Home)
		if err != nil {
			return plan, err
		}
		if err := errors.Join(verifyRetiredPurge(ctx, store), store.Close()); err != nil {
			plan.Status = "blocked"
			plan.Blockers = append(plan.Blockers, "purge could not safely verify the retired runtime")
			return plan, ctx.Err()
		}
	}
	if plan.RuntimeVerified {
		plan.Profiles, err = clipath.RetireProfiles(ctx, clipath.Options{
			Home: opts.Homes.RuntimeHome, UserHome: opts.Homes.UserHome, DryRun: true,
		})
		if err != nil {
			return plan, err
		}
	}
	verifiedReleases := map[string]bool{}
	if report.RuntimeResourcesVerified {
		_, releases, err := nativeinstall.ReadReleaseInventory(ctx, report.Home)
		if err != nil {
			return plan, err
		}
		// ReadReleaseInventory validates the exact release directory set and
		// rejects foreign entries before returning. The container itself is
		// therefore a verified managed directory for purge planning, even when
		// it contains more than the active release.
		verifiedReleases["releases"] = true
		for _, release := range releases {
			base := "releases/" + release.ID
			verifiedReleases[base], verifiedReleases[base+"/bin"] = true, true
			for index := 0; index < 2; index++ {
				file, _, _ := cleanupFileLocation(base, index)
				verifiedReleases[file] = false
			}
		}
	}
	removed := map[string]bool{}
	for _, resource := range report.Resources {
		if resource.Path == "." {
			continue
		}
		location := filepath.Join(report.Home, filepath.FromSlash(resource.Path))
		_, releaseMember := verifiedReleases[resource.Path]
		switch {
		case resource.Ownership == installownership.OwnedNative && !resource.Opaque && resource.Kind != "directory":
			plan.Remove = append(plan.Remove, location)
			removed[location] = true
		default:
			plan.Preserved = append(plan.Preserved, location)
			if opts.Purge && !retiredPurge && !releaseMember && resource.Ownership != installownership.OwnedNative && !knownUninstallData(resource) {
				plan.Blockers = append(plan.Blockers, "purge cannot remove an unverified entry: "+resource.Path)
			}
		}
	}
	for name, directory := range verifiedReleases {
		if directory {
			continue
		}
		location := filepath.Join(report.Home, filepath.FromSlash(name))
		if !removed[location] {
			plan.Remove = append(plan.Remove, location)
		}
	}
	slices.Sort(plan.Remove)
	registry, err := installregistry.Read(ctx, installregistry.Options{Homes: opts.Homes})
	if err != nil {
		return plan, err
	}
	projects := map[string]bool{}
	for _, project := range registry.Document.Projects {
		projects[project.Path] = true
		plan.References = appendRegisteredReferences(plan.References, project.Path, project.Surfaces)
	}
	plan.References = appendRegisteredReferences(plan.References, "", registry.Document.Global.Surfaces)
	for root := range projects {
		plan.projects = append(plan.projects, root)
	}
	slices.Sort(plan.projects)
	plan.globalRoot = opts.Project
	if plan.globalRoot == "" {
		plan.globalRoot = report.Home
	}
	verifyIndependent := installunit.IndependentLifecycleUnit
	observeRetired := recovering || retiredPurge
	if observeRetired {
		verifyIndependent = installunit.IndependentLifecycleUnitDuringRemoval
	}
	for _, reference := range append(slices.Clone(plan.References), UninstallReference{Tool: "agents", Kind: "global"}) {
		if reference.Kind != "global" && reference.Kind != "project" {
			continue
		}
		root := reference.Project
		if root == "" {
			root = plan.globalRoot
		}
		unit, err := verifyIndependent(ctx, installunit.Options{
			Homes: opts.Homes, Root: root, Tool: reference.Tool, Scope: reference.Kind, Environment: opts.Environment, Now: time.Now().UTC(),
		})
		if err == nil && unit != "" {
			plan.markUnit(unit)
			plan.References = slices.DeleteFunc(plan.References, func(ref UninstallReference) bool { return ref == reference })
		}
	}
	if observeRetired {
		contexts := slices.Clone(plan.projects)
		if opts.Project != "" {
			contexts = append(contexts, opts.Project)
		}
		slices.Sort(contexts)
		units, err := installunit.InspectDetachedUnitsDuringRemoval(ctx, installunit.Options{
			Homes: opts.Homes, Root: plan.globalRoot, Environment: opts.Environment, Now: time.Now().UTC(),
		}, slices.Compact(contexts))
		if err != nil {
			return plan, err
		}
		for _, unit := range units {
			plan.markUnit(unit)
		}
		lifecycle, err := installunit.InspectIndependentLifecycleUnitsDuringRemoval(ctx, installunit.Options{
			Homes: opts.Homes, Root: plan.globalRoot, Environment: opts.Environment, Now: time.Now().UTC(),
		})
		if err != nil {
			return plan, err
		}
		for _, unit := range lifecycle {
			plan.markUnit(unit)
		}
	} else if opts.IncludeHostIntegrations {
		options := installunit.Options{Homes: opts.Homes, Root: plan.globalRoot, Environment: opts.Environment, Now: time.Now().UTC()}
		if result, err := installunit.InspectClaudeRetirement(ctx, options, plan.projects); err == nil {
			plan.withNativeReference("claude", "", result.UnitID, result.Status)
		}
		if result, err := installunit.InspectCodexRetirement(ctx, options, plan.projects); err == nil {
			plan.withNativeReference("codex", "", result.UnitID, result.Status)
		}
		if result, err := installunit.InspectZCodeRetirement(ctx, options); err == nil {
			plan.withNativeReference("zcode", "", result.UnitID, result.Status)
		}
		options.Scope = "global"
		if result, err := installunit.InspectOpenCodeRetirement(ctx, options, plan.projects); err == nil {
			plan.withNativeReference("opencode", "", result.UnitID, result.Status)
		}
		if result, err := installunit.InspectPiRetirement(ctx, options, plan.projects); err == nil {
			plan.withNativeReference("pi", "", result.UnitID, result.Status)
		}
		if result, err := installunit.InspectCursorRetirement(ctx, options, plan.projects); err == nil {
			plan.withNativeReference("cursor", "", result.UnitID, result.Status)
		}
		dsh, err := installunit.InspectDSHRetirement(ctx, options)
		if err != nil {
			if ctx.Err() != nil {
				return plan, ctx.Err()
			}
			plan.Status = "blocked"
			plan.Remove = plan.Remove[:0]
			plan.Blockers = append(plan.Blockers, "could not safely verify DSH profiles for detachment")
			plan.References = append(plan.References, UninstallReference{Tool: "dsh", Kind: "native-host", Status: "unverified"})
			return plan, nil
		}
		if len(dsh.Profiles) != 0 {
			var oneUnit string
			for _, profile := range dsh.Profiles {
				if profile.UnitID != "" {
					plan.markUnit(profile.UnitID)
					oneUnit = profile.UnitID
				}
			}
			plan.withNativeReference("dsh", "", oneUnit, dsh.Status)
		}
		options.Scope = "project"
		contexts := slices.Clone(plan.projects)
		if opts.Project != "" {
			contexts = append(contexts, opts.Project)
		}
		slices.Sort(contexts)
		for _, root := range slices.Compact(contexts) {
			options.Root = root
			if result, err := installunit.InspectOpenCodeRetirement(ctx, options, plan.projects); err == nil {
				plan.withNativeReference("opencode", root, result.UnitID, result.Status)
			}
			if result, err := installunit.InspectPiRetirement(ctx, options, plan.projects); err == nil {
				plan.withNativeReference("pi", root, result.UnitID, result.Status)
			}
			if result, err := installunit.InspectCursorRetirement(ctx, options, plan.projects); err == nil {
				plan.withNativeReference("cursor", root, result.UnitID, result.Status)
			}
			if result, err := installunit.InspectCodexProjectRetirement(ctx, options); err == nil {
				plan.withNativeReference("codex", root, result.UnitID, result.Status)
			}
		}
	}
	{
		store, err := safeio.OpenInput(report.Home)
		if err != nil {
			return plan, err
		}
		units, readErr := store.ReadDirBounded(ctx, "state/go-v1/install-units", 10000)
		if errors.Is(readErr, fs.ErrNotExist) {
			readErr = nil
		}
		if err := errors.Join(readErr, store.Close()); err != nil {
			return plan, err
		}
		if slices.ContainsFunc(units, func(entry fs.DirEntry) bool {
			return !plan.detachableUnits[entry.Name()]
		}) {
			plan.References = append(plan.References, UninstallReference{Kind: "installed-units", Status: "review-required"})
		}
	}
	if opts.Project != "" {
		projects[opts.Project] = true
	}
	globalPending := true
	for _, root := range slices.Sorted(maps.Keys(projects)) {
		info, err := os.Lstat(root)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return plan, err
		}
		if err != nil || !info.IsDir() {
			plan.References = append(plan.References, UninstallReference{Project: root, Kind: "project", Status: "unavailable"})
			continue
		}
		options := githooks.Options{Root: root, Homes: opts.Homes, Environment: opts.Environment, Now: time.Now().UTC()}
		scope := "project"
		if globalPending {
			scope = "both"
		}
		observation, err := environmentstatus.Collect(ctx, environmentstatus.Options{
			Root: root, Homes: opts.Homes, Environment: opts.Environment, Now: options.Now, Scope: scope, Tools: []string{"all"},
		})
		if err != nil {
			if environmentstatus.IsSDKQueryRecoveryRequired(err) {
				return plan, err
			}
			plan.References = append(plan.References, UninstallReference{Project: root, Kind: "host-query", Status: "unverified"})
			continue
		}
		globalPending = false
		plan.appendHostReferences(root, observation)
		status, err := githooks.StatusFromSnapshot(ctx, options, observation.CommitHook)
		if err != nil || status.RecoveryRequired {
			plan.References = append(plan.References, UninstallReference{Project: root, Kind: "git-hook", Status: "unverified"})
			continue
		}
		pendingRetirement, err := githooks.RuntimeRetirementPending(ctx, status, report.Home)
		if err != nil || pendingRetirement {
			state := "recovery-required"
			if err != nil {
				state = "unverified"
			}
			plan.References = append(plan.References, UninstallReference{Project: root, Kind: "git-hook", Status: state})
			continue
		}
		referencesRuntime, err := githooks.ReferencesRuntime(ctx, status, report.Home)
		if err != nil {
			plan.References = append(plan.References, UninstallReference{Project: root, Kind: "git-hook", Status: "unverified"})
		} else if referencesRuntime {
			plan.References = append(plan.References, UninstallReference{Project: root, Kind: "git-hook", Status: "runtime-reference"})
		}
	}
	if globalPending {
		observation, err := environmentstatus.Collect(ctx, environmentstatus.Options{
			Root: plan.globalRoot, Homes: opts.Homes, Environment: opts.Environment, Now: time.Now().UTC(), Scope: "global", Tools: []string{"all"},
		})
		if err != nil {
			if environmentstatus.IsSDKQueryRecoveryRequired(err) {
				return plan, err
			}
			plan.References = append(plan.References, UninstallReference{Kind: "host-query", Status: "unverified"})
		} else {
			plan.appendHostReferences("", observation)
		}
	}
	if len(plan.References) != 0 && (retiredPurge || !opts.IncludeHostIntegrations || !canDetachUninstallReferences(plan.References)) {
		plan.Blockers = append(plan.Blockers, "host and project references require ownership checks before removal")
	}
	if len(plan.Blockers) != 0 {
		plan.Status = "blocked"
	} else if opts.Purge {
		plan.Remove = []string{report.Home}
	}
	return plan, ctx.Err()
}

func (plan *UninstallPlan) appendHostReferences(root string, observation environmentstatus.Report) {
	for _, tool := range observation.Tools {
		if !tool.Source.Present || !filepath.IsAbs(tool.Source.Locator) || !coversCachePath(plan.Home, tool.Source.Locator) {
			continue
		}
		project := root
		if tool.Scope == "global" {
			project = ""
		}
		if slices.ContainsFunc(plan.References, func(ref UninstallReference) bool {
			return ref.Tool == tool.Tool && ref.Project == project && ref.Kind == "native-host"
		}) {
			continue
		}
		plan.References = append(plan.References, UninstallReference{Project: project, Tool: tool.Tool, Kind: tool.Source.Kind, Status: "runtime-reference"})
	}
}

func (plan *UninstallPlan) withNativeReference(tool, project, unit, status string) {
	if unit == "" || (status != "ready" && status != "recovery-required" && status != "detached") {
		return
	}
	plan.markUnit(unit)
	matches := func(ref UninstallReference) bool {
		return ref.Project == project && ref.Tool == tool
	}
	registered := slices.ContainsFunc(plan.References, matches)
	plan.References = slices.DeleteFunc(plan.References, matches)
	if status != "detached" {
		plan.References = append(plan.References, UninstallReference{Tool: tool, Project: project, Kind: "native-host", Status: status})
	} else if registered {
		plan.References = append(plan.References, UninstallReference{Tool: tool, Project: project, Kind: "native-host", Status: "registry-only"})
	}
}

func (plan *UninstallPlan) markUnit(unit string) {
	if plan.detachableUnits == nil {
		plan.detachableUnits = map[string]bool{}
	}
	plan.detachableUnits[unit] = true
}

func canDetachUninstallReferences(references []UninstallReference) bool {
	return !slices.ContainsFunc(references, func(ref UninstallReference) bool {
		if ref.Kind == "native-host" {
			return ref.Status != "ready" && ref.Status != "recovery-required" && ref.Status != "registry-only"
		}
		return ref.Kind != "git-hook" || ref.Project == "" || ref.Status != "runtime-reference" && ref.Status != "recovery-required"
	})
}

func knownUninstallData(resource installownership.Resource) bool {
	if resource.Ownership != installownership.UserData {
		return false
	}
	head, _, _ := strings.Cut(resource.Path, "/")
	return head == "state" || head == "logs" || head == "backups"
}

func appendRegisteredReferences(output []UninstallReference, project string, surfaces map[string][]string) []UninstallReference {
	var tools []string
	for tool := range surfaces {
		tools = append(tools, tool)
	}
	slices.Sort(tools)
	for _, tool := range tools {
		for _, surface := range surfaces[tool] {
			output = append(output, UninstallReference{Project: project, Tool: tool, Kind: surface, Status: "review-required"})
		}
	}
	return output
}

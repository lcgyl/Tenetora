package installplan

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/projectdiscovery"
)

type collector func(string) (environmentstatus.Report, error)

func unit(kind, root string) Unit {
	key := kind
	if kind == "project" {
		key = "project:" + root
	}
	return Unit{Key: key, Kind: kind, ProjectPath: root, Targets: map[string][]string{}, RuntimeOwners: map[string]string{}, Checks: []Check{}}
}
func surfacePresent(row environmentstatus.ToolInstall) bool {
	if row.Source.Present {
		return true
	}
	if !slices.Contains([]string{"missing", ""}, row.State) {
		return true
	}
	for _, item := range row.Skills {
		if item.State != "missing" {
			return true
		}
	}
	return false
}
func governancePresent(ctx context.Context, root, home string) (bool, error) {
	value, err := governance.ClassifyMachineGovernance(ctx, root, home)
	return value.Status != "absent", err
}

func selectUnits(ctx context.Context, o Options, tools []string, caps map[string]platform, registry installregistry.Snapshot, current environmentstatus.Report, collect collector, ownedDSH bool) ([]Unit, []string, []string, error) {
	units, stale, discovered := []Unit{}, []string{}, []string{}
	if !o.Existing {
		global, project := unit("global", o.Root), unit("project", o.Root)
		for _, tool := range tools {
			scopes := []string{o.Scope}
			if o.Scope == "" {
				scopes = []string{caps[tool].DefaultScope}
			}
			if o.Scope == "both" {
				scopes = []string{"global", "project"}
			}
			if caps[tool].Installer == "cordis-bundle" {
				scopes = []string{"global"}
			}
			for _, scope := range scopes {
				if scope == "global" {
					global.Targets[tool] = []string{scope}
				} else {
					if installregistry.IsReservedProjectRoot(o.Root, o.Homes) {
						return nil, stale, discovered, errors.New("selected project is a reserved machine or user home")
					}
					project.Targets[tool] = []string{scope}
				}
			}
		}
		if len(global.Targets) > 0 {
			units = append(units, global)
		}
		if len(project.Targets) > 0 {
			units = append(units, project)
		}
		return units, stale, discovered, nil
	}
	if o.Scope == "" || o.Scope == "global" || o.Scope == "both" {
		global := unit("global", o.Root)
		for _, tool := range tools {
			row, _ := findRow(current, tool, "global")
			present := surfacePresent(row) || len(registry.Document.Global.Surfaces[tool]) > 0 || tool == "dsh" && ownedDSH
			if !present && tool == "zcode" {
				// An explicit storage change is an update of the authenticated
				// old unit, even while the new selected SDK home is absent.
				// Native ZCode keeps copy regardless of the raw requested mode.
				// Observation only selects a plan row; Execute revalidates it.
				owned, err := installunit.AssessZCodeRetargetSource(ctx, installunit.Options{Action: "update", Root: o.Root, Homes: o.Homes, Tool: tool, Scope: "global", Mode: o.Mode, Now: o.Now, Environment: o.Environment})
				if err != nil {
					return nil, stale, discovered, err
				}
				present = owned
			}
			if present {
				global.Targets[tool] = []string{"global"}
			}
		}
		if len(global.Targets) > 0 {
			units = append(units, global)
		}
	}
	if o.Scope == "global" {
		return units, stale, discovered, nil
	}
	registered := map[string]bool{}
	candidates := map[string]bool{}
	if o.Scope == "project" || o.Scope == "both" {
		candidates[o.Root] = true
	} else {
		for _, entry := range registry.Document.Projects {
			registered[entry.Path] = true
			candidates[entry.Path] = true
		}
		candidates[o.Root] = true
		for _, entry := range o.Discoveries {
			if err := projectdiscovery.Revalidate(ctx, entry); err != nil {
				return nil, stale, discovered, err
			}
			if !registered[entry.Path] {
				discovered = append(discovered, entry.Path)
			}
			candidates[entry.Path] = true
		}
	}
	paths := []string{}
	for path := range candidates {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, stale, discovered, err
		}
		selected, err := installregistry.CanonicalProjectPath(path, o.Homes)
		if err != nil {
			if path == o.Root && (o.Scope == "project" || o.Scope == "both") {
				return nil, stale, discovered, err
			}
			if registered[path] {
				stale = append(stale, path)
			}
			continue
		}
		info, err := os.Lstat(selected)
		if os.IsNotExist(err) || err == nil && !info.IsDir() {
			if registered[path] {
				stale = append(stale, path)
			}
			continue
		}
		if err != nil {
			return nil, stale, discovered, err
		}
		observed, err := collect(selected)
		if err != nil {
			return nil, stale, discovered, err
		}
		project := unit("project", selected)
		for _, tool := range tools {
			if tool == "dsh" {
				continue
			}
			row, _ := findRow(observed, tool, "project")
			if surfacePresent(row) {
				project.Targets[tool] = []string{"project"}
			}
		}
		present, err := governancePresent(ctx, selected, o.Homes.RuntimeHome)
		if err != nil {
			return nil, stale, discovered, err
		}
		if len(project.Targets) == 0 && !present {
			if o.Scope == "project" || o.Scope == "both" {
				return nil, stale, discovered, errors.New("explicit project has no existing Tenetora installation or governance; global matches cannot satisfy this project scope")
			}
			if registered[path] {
				stale = append(stale, path)
			}
			continue
		}
		project.GovernanceOnly = len(project.Targets) == 0
		units = append(units, project)
	}
	slices.Sort(stale)
	slices.Sort(discovered)
	discovered = slices.Compact(discovered)
	return units, stale, discovered, nil
}

func assignOwners(units []Unit, caps map[string]platform) {
	for tool, cap := range caps {
		if cap.Installer != "runtime-adapter" {
			continue
		}
		global, project := false, false
		for _, unit := range units {
			for _, scope := range unit.Targets[tool] {
				global = global || scope == "global"
				project = project || scope == "project"
			}
		}
		owner := "global"
		if project {
			owner = "project"
		}
		if global && project {
			owner = cap.Preference
		}
		for i := range units {
			if len(units[i].Targets[tool]) > 0 {
				units[i].RuntimeOwners[tool] = owner
			}
		}
	}
}

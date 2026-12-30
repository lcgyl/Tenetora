package installmachine

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const upgradeHookKind = "upgrade-hooks"

type upgradeHookCapture struct {
	project string
	index   int
	before  *githooks.MachineHooks
}

type upgradeHookProjection struct {
	Project string `json:"project_path"`
	githooks.MachineHookProjection
}

type UpgradeHookOutcome struct {
	Project string `json:"project_path"`
	githooks.MachineHookResult
}

func upgradeHookOptions(o installplan.Options, project string) githooks.Options {
	return githooks.Options{Root: project, Homes: o.Homes, Environment: o.Environment, Now: o.Now}
}

func upgradeHookProjects(o installplan.Options, plan installplan.Plan) []string {
	projects := []string{o.Root}
	if o.Scope == "" {
		for _, unit := range plan.Units {
			if unit.Kind == "project" && unit.ProjectPath != "" && unit.ProjectPath != o.Root {
				projects = append(projects, unit.ProjectPath)
			}
		}
		slices.Sort(projects[1:])
		projects = slices.Compact(projects)
	}
	return projects
}

func upgradeHookKey(current, project string) string {
	if project == current {
		return upgradeHookKind
	}
	return upgradeHookKind + ":" + digest([]byte(project))
}

func captureUpgradeHooks(ctx context.Context, o installplan.Options, projects []string, units []installplan.Unit,
	governance []*governanceKeep, surfaces int, snapshots []privateSnapshot, command, sha string) ([]upgradeHookCapture, []privateSnapshot, error) {
	var captures []upgradeHookCapture
	var publishers []*githooks.MachineHooks
	for _, project := range projects {
		options := upgradeHookOptions(o, project)
		index := slices.IndexFunc(units, func(unit installplan.Unit) bool { return unit.ProjectPath == project })
		options.SharedIgnore = index >= 0 && !governance[index].input.IsLegacyMigration()
		before, err := githooks.CaptureMachine(ctx, options, command, sha, publishers...)
		if err != nil {
			return captures, snapshots, fmt.Errorf("inspect Git Hooks for %s: %w", project, err)
		}
		if before == nil {
			continue
		}
		publishers = append(publishers, before)
		captures = append(captures, upgradeHookCapture{project: project, index: len(snapshots) - 1, before: before})
		if options.SharedIgnore && before.NeedsIgnorePreparation() {
			shared := governance[index].input
			if err := shared.PrepareMachineIgnore(ctx, githooks.MachineIgnoreRules()); err != nil {
				return captures, snapshots, err
			}
			raw, err := shared.EncodeBefore()
			if err != nil {
				return captures, snapshots, err
			}
			snapshots[surfaces+index+1].Payload = raw
		}
		raw, err := before.EncodeBefore()
		if err != nil {
			return captures, snapshots, err
		}
		snapshots = slices.Insert(snapshots, len(snapshots)-1,
			privateSnapshot{Key: upgradeHookKey(o.Root, project), Kind: upgradeHookKind, Payload: raw})
	}
	return captures, snapshots, nil
}

func (result *Result) recordUpgradeHook(current, project string, status githooks.MachineHookResult) {
	if project == current {
		result.Hooks = &status
	}
	result.ProjectHooks = append(result.ProjectHooks, UpgradeHookOutcome{Project: project, MachineHookResult: status})
}

func (grant upgradeActivationGrant) hookProjections(current string) []upgradeHookProjection {
	if grant.Hooks != nil {
		return []upgradeHookProjection{{Project: current, MachineHookProjection: *grant.Hooks}}
	}
	return grant.ProjectHooks
}

func (h upgradeHookProjection) compensate(ctx context.Context, o installplan.Options, store *safeio.Store) error {
	if err := githooks.CompensateMachine(ctx, upgradeHookOptions(o, h.Project), store, h.Before); err != nil {
		return fmt.Errorf("restore Git Hooks for %s: %w", h.Project, err)
	}
	return nil
}

func (h upgradeHookProjection) finalize(ctx context.Context, o installplan.Options, store *safeio.Store) error {
	if err := githooks.FinalizeMachine(ctx, upgradeHookOptions(o, h.Project), store, h.Before); err != nil {
		return fmt.Errorf("finalize Git Hooks for %s: %w", h.Project, err)
	}
	return nil
}

func recoverUpgradeHooks(o installplan.Options, plan installplan.Plan, snapshots []snapshotReference) ([]upgradeHookProjection, error) {
	projects := make(map[string]string)
	for _, project := range upgradeHookProjects(o, plan) {
		projects[upgradeHookKey(o.Root, project)] = project
	}
	var hooks []upgradeHookProjection
	for _, before := range snapshots {
		if before.Kind != upgradeHookKind {
			continue
		}
		project, ok := projects[before.Key]
		if !ok {
			return nil, ErrRecovery
		}
		delete(projects, before.Key)
		hooks = append(hooks, upgradeHookProjection{Project: project,
			MachineHookProjection: githooks.MachineHookProjection{Before: before.Proof}})
	}
	return hooks, nil
}

func (grant upgradeActivationGrant) checkHookSnapshots(o installplan.Options, selected *restartJournal) error {
	if grant.Hooks != nil && len(grant.ProjectHooks) != 0 {
		return ErrRecovery
	}
	before, err := recoverUpgradeHooks(o, selected.intent.Plan, selected.journal.snapshots)
	if err != nil {
		return err
	}
	applied := grant.hookProjections(o.Root)
	if len(applied) != len(before) {
		return ErrRecovery
	}
	for i := range before {
		if applied[i].Project != before[i].Project || applied[i].Before != before[i].Before {
			return errors.Join(ErrRecovery, errors.New("Git Hook projection differs from captured projects"))
		}
	}
	return nil
}

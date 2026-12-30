package installunit

import "context"

// InspectDetachedUnitsDuringRemoval rechecks completed detachments for a
// caller that has authenticated the runtime's removal journal. A retained
// unit counts only if the host-specific inspection confirms detachment.
func InspectDetachedUnitsDuringRemoval(ctx context.Context, options Options, projects []string) ([]string, error) {
	options.observeRetiredRuntime = true
	options.Scope = "global"
	var units []string
	detached := func(id, status string, err error) {
		if err == nil && status == "detached" && id != "" {
			units = append(units, id)
		}
	}
	claude, err := InspectClaudeRetirement(ctx, options, projects)
	detached(claude.UnitID, claude.Status, err)
	codex, err := InspectCodexRetirement(ctx, options, projects)
	detached(codex.UnitID, codex.Status, err)
	zcode, err := InspectZCodeRetirement(ctx, options)
	detached(zcode.UnitID, zcode.Status, err)
	dsh, err := InspectDSHRetirement(ctx, options)
	if err != nil {
		return nil, err
	}
	for _, profile := range dsh.Profiles {
		detached(profile.UnitID, profile.Status, nil)
	}
	observeAdapters := func() {
		opencode, err := InspectOpenCodeRetirement(ctx, options, projects)
		detached(opencode.UnitID, opencode.Status, err)
		pi, err := InspectPiRetirement(ctx, options, projects)
		detached(pi.UnitID, pi.Status, err)
		cursor, err := InspectCursorRetirement(ctx, options, projects)
		detached(cursor.UnitID, cursor.Status, err)
	}
	observeAdapters()
	options.Scope = "project"
	for _, project := range projects {
		options.Root = project
		observeAdapters()
		codex, err := InspectCodexProjectRetirement(ctx, options)
		detached(codex.UnitID, codex.Status, err)
	}
	return units, ctx.Err()
}

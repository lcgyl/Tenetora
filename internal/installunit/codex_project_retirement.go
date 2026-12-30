package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type CodexProjectRetirement struct {
	Status           string `json:"status"`
	Changed          bool   `json:"changed"`
	RecoveryRequired bool   `json:"recovery_required"`
	UnitID           string `json:"-"`
}

func InspectCodexProjectRetirement(ctx context.Context, options Options) (CodexProjectRetirement, error) {
	return observeCodexProjectRetirement(ctx, codexProjectRetirementOptions(options))
}

func ApplyCodexProjectRetirement(ctx context.Context, options Options) (CodexProjectRetirement, error) {
	options = codexProjectRetirementOptions(options)
	observed, err := observeCodexProjectRetirement(ctx, options)
	if err != nil || observed.Status == "detached" {
		return observed, err
	}
	originalCheckpoint := options.Checkpoint
	// Re-observe foreign runtime references after settling any interrupted
	// transaction, while the original off writer holds the unit's locks.
	options.Checkpoint = func(ctx context.Context, phase string) error {
		if originalCheckpoint != nil {
			if err := originalCheckpoint(ctx, phase); err != nil {
				return err
			}
		}
		if phase == "after-recovery" {
			_, err := observeCodexProjectRetirement(ctx, options)
			return err
		}
		return nil
	}
	result, err := Execute(ctx, options)
	if err != nil {
		if result.RecoveryRequired {
			observed.Status, observed.RecoveryRequired = "recovery-required", true
		}
		return observed, err
	}
	if result.HookMode != "off" || result.RegistrationState != "project-hooks-removed" ||
		!result.OperationCommitted || !result.Durable || result.RecoveryRequired || result.Postflight != "pass" {
		observed.Status, observed.RecoveryRequired = "recovery-required", true
		return observed, ErrRecovery
	}
	finished, err := observeCodexProjectRetirement(ctx, options)
	if err != nil || finished.Status != "detached" || finished.UnitID != observed.UnitID {
		observed.Status, observed.RecoveryRequired = "recovery-required", true
		return observed, errors.Join(err, ErrRecovery)
	}
	finished.Changed = true
	return finished, nil
}

func codexProjectRetirementOptions(o Options) Options {
	o.Tool, o.Scope, o.Action, o.CodexHooks = "codex", "project", "update", "off"
	o.Force, o.RequireFull, o.CodexLegacyRepair = false, false, false
	o.TargetRoot = ""
	if o.Mode == "" {
		o.Mode = "auto"
	}
	return o
}

func observeCodexProjectRetirement(ctx context.Context, o Options) (out CodexProjectRetirement, returned error) {
	out = CodexProjectRetirement{Status: "unverified"}
	_, found, err := CodexProjectRemovalTarget(ctx, o)
	if err != nil || !found {
		return out, errors.Join(err, errors.New("Codex project has no authenticated fallback descriptor for this home"))
	}
	s, err := selectRecoveryAssessmentUnit(ctx, o)
	if err != nil {
		return out, err
	}
	defer s.close()
	if s.codexProject == nil || s.codexProject.projectStore.Path() != s.options.Root ||
		s.binding.ProjectSHA256 != digest([]byte(s.options.Root)) {
		return out, ErrConflict
	}
	out.UnitID = s.binding.UnitID
	if err := checkCodexProjectRetirementConfig(ctx, s); err != nil {
		return out, err
	}
	operation, err := s.readOperationReadonly(ctx)
	if err != nil || operation == nil {
		return out, errors.Join(err, ErrRecovery)
	}
	defer operation.wire.close()
	controller, err := s.selectController(ctx)
	if err != nil {
		return out, err
	}
	defer controller.close()
	view, err := s.selectRecovery(ctx, operation)
	if err != nil {
		return out, err
	}
	defer view.close()
	if err := errors.Join(view.check(ctx, s), controller.check(ctx, s)); err != nil {
		return out, err
	}
	if view.pending || !view.terminalPresent {
		// The ordinary off writer authenticates and restores this same
		// controller before reading the current hooks again.
		out.Status, out.RecoveryRequired = "recovery-required", true
		return out, nil
	}
	r := view.current
	if r.CodexProject == nil || r.Codex != nil || s.codexRecordedProjectRoot(*r.CodexProject) != s.options.Root ||
		r.CodexProject.Path != s.codexProjectPath() || len(r.CodexProjects) != 0 {
		return out, ErrConflict
	}
	if err := s.verifyReceipt(ctx, r); err != nil {
		return out, err
	}
	previous, err := s.codexProjectIntentForReceipt(ctx, r)
	if err != nil {
		return out, err
	}
	name := r.CodexProject.Path
	raw, input, err := s.target.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	proposed, err := codexintegration.MergeProject(raw, nil, previous.Owned)
	if err != nil {
		return out, err
	}
	var foreign map[string]any
	if err := strictjson.Decode(proposed.JSON, &foreign); err != nil || foreign == nil {
		return out, errors.Join(err, ErrConflict)
	}
	if codexProjectRetirementReference(foreign, s.options.Homes.RuntimeHome) {
		return out, errors.New("Codex user hooks still reference the selected runtime home")
	}
	if r.CodexProject.Mode == "off" {
		out.Status = "detached"
	} else if r.CodexProject.Mode == "project-fallback" && previous.Owned != nil {
		tracked, err := source.LifecycleTracked(ctx, s.options.Root, ".codex/hooks.json")
		if err != nil {
			return out, err
		}
		if tracked && !s.options.AllowTrackedCodexHooks {
			return out, errors.New("tracked Codex project hooks require an explicit tracked-hook decision")
		}
		out.Status = "ready"
	} else {
		return out, ErrConflict
	}
	return out, errors.Join(input.Check(ctx, s.target, name), view.check(ctx, s), controller.check(ctx, s))
}

func checkCodexProjectRetirementConfig(ctx context.Context, s *selected) (returned error) {
	store := s.codexProject.projectStore
	const name = ".codex/config.toml"
	raw, selected, err := store.SelectInput(ctx, name, codexintegration.MaxConfigBytes, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	document, err := codexintegration.DecodeConfig(raw)
	if err != nil {
		return err
	}
	if codexProjectRetirementReference(document, s.options.Homes.RuntimeHome) {
		return errors.New("Codex project configuration still references the selected runtime home")
	}
	return selected.Check(ctx, store, name)
}

func codexProjectRetirementReference(value any, home string) bool {
	switch value := value.(type) {
	case string:
		return codexMentionsRetiredPath(value, home) || codexMentionsRetiredPath(value, filepath.ToSlash(home))
	case map[string]any:
		for _, child := range value {
			if codexProjectRetirementReference(child, home) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if codexProjectRetirementReference(child, home) {
				return true
			}
		}
	}
	return false
}

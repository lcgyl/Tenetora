package installunit

import (
	"context"
	"os"
	"path"
	"path/filepath"

	"github.com/lcgyl/tenetora"
)

// IndependentLifecycleUnit authenticates a Skills-only installation whose
// files and links can stay in the host after runtime removal.
func IndependentLifecycleUnit(ctx context.Context, opts Options) (string, error) {
	return independentLifecycleUnit(ctx, opts)
}

// IndependentLifecycleUnitDuringRemoval verifies only the existing Skills and
// their retained receipt. The caller must have authenticated its removal
// journal for this runtime before calling it.
func IndependentLifecycleUnitDuringRemoval(ctx context.Context, opts Options) (string, error) {
	opts.observeRetiredRuntime = true
	return independentLifecycleUnit(ctx, opts)
}

func independentLifecycleUnit(ctx context.Context, opts Options) (string, error) {
	opts.Action, opts.Mode = "update", "auto"
	opts.Force, opts.RequireFull = false, false
	opts.AllowSkillsOnly = true
	selected, err := selectRecoveryAssessmentUnit(ctx, opts)
	if err != nil {
		return "", err
	}
	defer selected.close()
	current, err := readWire(ctx, selected.home, selected.currentPath)
	if err != nil {
		return "", err
	}
	defer current.close()
	if !current.present {
		return "", nil
	}
	receipt, err := selected.decodeReceipt(current.raw)
	if err != nil {
		return "", err
	}
	if !isIndependentLifecycle(receipt) {
		return "", nil
	}
	allowed := make(map[string]bool)
	for _, skill := range tenetora.LifecycleSkills() {
		// Lifecycle-only units use two valid target shapes. Agents and
		// project lifecycle surfaces bind Target directly to the skills
		// directory, while host adapters bind Target to their parent and
		// materialize a nested skills directory.
		for _, base := range []string{
			path.Join(selected.binding.Target, skill),
			path.Join(selected.binding.Target, "skills", skill),
		} {
			allowed[base+"/SKILL.md"], allowed[base+"/VERSION"] = true, true
		}
	}
	if len(receipt.Links) > 0 {
		allowed, err = selected.lifecyclePaths(receipt.Source, receipt.Lifecycle)
		if err != nil {
			return "", err
		}
		if len(allowed) != len(receipt.Resources) {
			return "", nil
		}
	}
	if len(receipt.Resources) == 0 {
		return "", nil
	}
	for _, proof := range receipt.Resources {
		if !allowed[proof.Path] {
			return "", nil
		}
	}
	floor, err := selected.floor(ctx)
	if err != nil {
		return "", err
	}
	if floor.Revision != receipt.Revision || floor.ID != receipt.TransactionID || floor.ReceiptSHA256 != digest(current.raw) {
		return "", ErrConflict
	}
	if err := selected.verifyReceiptResources(ctx, receipt, true); err != nil {
		return "", err
	}
	if len(receipt.Links) > 0 {
		op, err := selected.readOperationReadonly(ctx)
		if err != nil {
			return "", err
		}
		if op == nil {
			return "", ErrConflict
		}
		defer func() { op.wire.close() }()
		view, err := selected.selectRecovery(ctx, op)
		if err != nil {
			return "", err
		}
		defer view.close()
		if view.pending || !view.terminalPresent ||
			view.terminal.Status != "committed" && (view.terminal.Status != "aborted" || op.Status != "rolled-back") ||
			digest(view.currentRaw) != floor.ReceiptSHA256 {
			return "", ErrRecovery
		}
		if err := view.check(ctx, selected); err != nil {
			return "", err
		}
		if err := selected.verifyLifecycleLinks(ctx, receipt); err != nil {
			return "", err
		}
		runtimeRoot, err := selected.home.RootInfo()
		if err != nil {
			return "", err
		}
		for _, link := range receipt.Links {
			if err := selected.checkOutsideRuntime(runtimeRoot, path.Dir(link.Path)); err != nil {
				return "", err
			}
			if err := selected.checkOutsideRuntime(runtimeRoot, link.TargetRoot); err != nil {
				return "", err
			}
		}
	}
	if err := current.version.Check(ctx, selected.home, selected.currentPath); err != nil {
		return "", err
	}
	if err := selected.checkRoots(ctx, false); err != nil {
		return "", err
	}
	return selected.binding.UnitID, nil
}

// InspectIndependentLifecycleUnitsDuringRemoval reports Skills-only units whose
// files and links remain valid after the runtime home is retired. The caller
// must already hold the authenticated removal journal for this runtime.
func InspectIndependentLifecycleUnitsDuringRemoval(ctx context.Context, opts Options) ([]string, error) {
	opts.observeRetiredRuntime = true
	var units []string
	for _, tool := range []string{"agents", "claude", "codex", "opencode", "pi", "zcode", "dsh", "cursor"} {
		for _, scope := range []string{"global", "project"} {
			if scope == "project" && opts.Root == "" {
				continue
			}
			candidate := opts
			candidate.Tool, candidate.Scope = tool, scope
			unit, err := independentLifecycleUnit(ctx, candidate)
			if err != nil || unit == "" {
				continue
			}
			units = append(units, unit)
		}
	}
	return units, ctx.Err()
}

func isIndependentLifecycle(r receipt) bool {
	return (r.Runtime == nil || runtimeRecordShadow(r.Runtime)) &&
		r.Claude == nil && r.Codex == nil && r.CodexProject == nil &&
		len(r.CodexProjects) == 0 && (r.DSH == nil || r.DSH.Mode == "skills-only") &&
		r.ZCode == nil
}

// Check directory identity rather than path spelling, including on volumes
// where differently cased names may name the same runtime home.
func (s *selected) checkOutsideRuntime(runtimeRoot os.FileInfo, relative string) error {
	for dir := filepath.Join(s.target.Path(), filepath.FromSlash(relative)); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() || os.SameFile(info, runtimeRoot) {
			return ErrConflict
		}
		if filepath.Dir(dir) == dir {
			return nil
		}
	}
}

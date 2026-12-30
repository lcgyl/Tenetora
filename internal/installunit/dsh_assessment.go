package installunit

import "context"

// AssessDSHMerge is read-only preparation of the same bounded profile, full
// YAML and owned journal contract used by Execute. It never creates a lock,
// anchor or controller, and a true value grants no publication authority.
func AssessDSHMerge(ctx context.Context, options Options) (eligible bool, returned error) {
	if !dshUnitScope(options.Tool, options.Scope) || options.Mode != "copy" && options.Mode != "auto" && options.Mode != "symlink" {
		return false, ErrUnsupported
	}
	s, err := selectUnitPhase(ctx, options, true)
	if recoveryInputMissing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer s.close()
	var current receipt
	op, err := s.readOperationReadonly(ctx)
	if err != nil {
		return false, err
	}
	if op != nil {
		defer op.wire.close()
		controller, err := s.selectController(ctx)
		if err != nil {
			return false, err
		}
		defer controller.close()
		view, err := s.selectRecovery(ctx, op)
		if err != nil {
			return false, err
		}
		defer view.close()
		if view.pending || !view.terminalPresent || view.terminal.Status != "committed" {
			return false, nil
		}
		current = view.current
		if err := view.check(ctx, s); err != nil {
			return false, err
		}
		if err := controller.check(ctx, s); err != nil {
			return false, err
		}
	} else {
		if options.Action == "update" {
			return false, ErrConflict
		}
		for _, r := range s.resources {
			if s.dshPatch(r.Path) {
				continue
			}
			if _, err := s.target.EntryKind(r.Path); !recoveryInputMissing(err) {
				return false, ErrConflict
			}
		}
	}
	if err := s.observeDSH(ctx, current); err != nil {
		return false, err
	}
	if err := s.validateDSHPolicy(ctx); err != nil {
		return false, err
	}
	if s.dsh.version != nil {
		if err := s.dsh.version.Check(ctx, s.target, s.dsh.patch); err != nil {
			return false, err
		}
	}
	return true, s.checkRoots(ctx, true)
}

package installunit

import (
	"context"
	"errors"
)

// AssessCursorMerge observes the same shared-config/history contract as
// Execute. A true result grants no write authority. It prepares no directory,
// lock or anchor and never recovers a pending transaction.
func AssessCursorMerge(ctx context.Context, options Options) (eligible bool, returned error) {
	if options.Tool != "cursor" || (options.Scope != "project" && options.Scope != "global") || options.Mode != "copy" && options.Mode != "auto" && options.Mode != "symlink" {
		return false, ErrUnsupported
	}
	s, err := selectUnitPhase(ctx, options, true)
	if recoveryInputMissing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var controller *controllerSelection
	var view *recoveryView
	defer func() {
		if returned == nil && eligible {
			if err := s.checkRoots(ctx, true); err != nil {
				returned = err
			}
			if returned == nil && controller != nil {
				returned = controller.check(ctx, s)
			}
			if returned == nil && view != nil {
				returned = view.check(ctx, s)
			}
			if returned == nil && s.cursor != nil && s.cursor.version != nil {
				returned = s.cursor.version.Check(ctx, s.target, s.primaryRuntimePath())
			}
			if returned != nil {
				eligible = false
			}
		}
		view.close()
		controller.close()
		s.close()
	}()
	op, err := s.readOperationReadonly(ctx)
	if err != nil {
		return false, err
	}
	var current receipt
	var raw []byte
	if op != nil {
		defer op.wire.close()
		controller, err = s.selectController(ctx)
		if err != nil {
			return false, err
		}
		view, err = s.selectRecovery(ctx, op)
		if err != nil {
			return false, err
		}
		if view.pending || !view.terminalPresent || view.terminal.Status != "committed" {
			return false, nil
		}
		current, raw = view.current, view.currentRaw
	} else {
		if s.options.Action == "update" {
			return false, ErrConflict
		}
		if err := s.checkCursorFreshSurface(ctx); err != nil {
			return false, err
		}
	}
	if err := s.observeCursor(ctx, current, raw); err != nil {
		return false, err
	}
	return true, nil
}

func (s *selected) checkCursorFreshSurface(ctx context.Context) error {
	if _, err := s.home.EntryKind(s.currentPath); !recoveryInputMissing(err) {
		return errors.Join(ErrConflict, err)
	}
	entries, err := s.home.ReadDirBounded(ctx, s.unitDir+"/transactions", maxTransactions)
	if err != nil && !recoveryInputMissing(err) {
		return err
	}
	if len(entries) != 0 {
		return ErrConflict
	}
	for _, r := range s.resources {
		if s.cursorHooks(r.Path) {
			continue
		}
		if _, err := s.target.EntryKind(r.Path); !recoveryInputMissing(err) {
			return errors.Join(ErrConflict, err)
		}
	}
	for _, directory := range s.resourceDirectories() {
		if !s.exclusiveSkillDirectory(directory) {
			continue
		}
		if _, err := s.target.EntryKind(directory); !recoveryInputMissing(err) {
			return errors.Join(ErrConflict, err)
		}
	}
	return nil
}

package installunit

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// This is a routing fence only: an already observed controller for this exact
// binding and selected cache must reach ordinary controller qualification and
// retained recovery before baseline retarget discovery. No editable phase,
// proposal bytes or absent/pending current pointer grants mutation authority.
func (s *selected) selectedZcodeRecoveryNamespace(ctx context.Context) (bool, error) {
	w, err := readWire(ctx, s.home, s.operationPath)
	if errors.Is(err, safeio.ErrFixedPending) && s.options.machineMembership != nil {
		// Only the retained machine restart may advance to the controller's
		// immutable intent and membership checks when the live hint is pending.
		if err := s.options.machineMembership.check(ctx); err != nil {
			return false, err
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer w.close()
	if !w.present {
		return false, nil
	}
	var o operation
	if strictjson.Decode(w.raw, &o) != nil || o.Format != operationFormat || o.Binding != s.binding || !idPattern.MatchString(o.ID) || o.Revision == 0 || !validSource(o.Source) || o.Proposal.Binding != o.Binding {
		return false, ErrConflict
	}
	cache, err := transferCache(s.target.Path(), o.Proposal)
	if o.Proposal.MachineRestore != nil {
		// A compensated first installation has no active ZCode projection.
		// The issued installation still identifies the exact selected cache.
		// Normal controller qualification authenticates the restored state.
		var issued receipt
		if strictjson.Decode(o.Proposal.MachineRestore.IssuedAfter, &issued) != nil ||
			issued.Binding != o.Binding || issued.ZCode == nil {
			return false, ErrConflict
		}
		cache, err = transferCache(s.target.Path(), issued)
	} else if o.Proposal.Source != o.Source || o.Proposal.ZCode == nil {
		return false, ErrConflict
	}
	if err != nil {
		return false, err
	}
	return cache == s.zcode.cacheBase, nil
}

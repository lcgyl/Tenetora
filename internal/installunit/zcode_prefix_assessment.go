package installunit

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Query-only counterpart for a genuinely absent requested target. Authenticate
// the same home principal and live old unit; a directory name or raw receipt
// alone never turns that observation into write authority.
func (s *selected) assessMissingTargetZcodePrincipal(ctx context.Context) (required bool, returned error) {
	if s.zcode == nil || ctx.Value(zcodeCandidateKey{}) != nil {
		return false, nil
	}
	home, err := safeio.Open(s.options.Homes.RuntimeHome)
	if err != nil {
		return false, err
	}
	defer func() {
		returned = errors.Join(returned, home.Close())
		if returned != nil {
			required = false
		}
	}()
	root, err := home.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return false, err
	}
	defer func() {
		returned = errors.Join(returned, root.Close())
		if returned != nil {
			required = false
		}
	}()
	facts, err := root.Facts()
	if err != nil {
		return false, err
	}
	probe := &selected{options: s.options, home: home, zcode: s.zcode, binding: binding{HomeSHA256: digest([]byte(s.options.Homes.RuntimeHome)), HomeID: facts.NativeID}}
	records, wires, err := probe.readZcodeTransfers(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		for _, w := range wires {
			returned = errors.Join(returned, closeTransferWire(w))
		}
		if returned != nil {
			required = false
		}
	}()
	if len(records) > 0 && !records[len(records)-1].settled {
		return false, ErrRecovery
	}
	pending, err := probe.assessZcodePrefixMaintenance(ctx)
	if err != nil || !pending {
		return false, err
	}
	if len(records) == 0 {
		return false, ErrRecovery
	}
	head := records[len(records)-1]
	w, err := readWire(ctx, home, stateDirectory+"/"+head.intent.New.Binding.UnitID+"/current.json")
	if err != nil {
		return false, err
	}
	defer func() {
		returned = errors.Join(returned, closeTransferWire(w))
		if returned != nil {
			required = false
		}
	}()
	old, _, controller, _, err := probe.zcodeOldCandidate(ctx, head.intent.New.Binding, w.raw)
	if err != nil {
		return false, err
	}
	defer old.close()
	defer controller.close()
	if err := controller.check(ctx, old); err != nil {
		return false, err
	}
	if err := old.checkRoots(ctx, true); err != nil {
		return false, err
	}
	if err := root.Check(ctx, home, "."); err != nil {
		return false, err
	}
	inputs := append(append([]*wire{}, wires...), w)
	if err := probe.checkObservedZcodePrefixInputs(ctx, inputs); err != nil {
		return false, err
	}
	return true, nil
}

// Reuse the original selected inputs through the final observation. Reopening
// a same-byte replacement here would turn a changed view into a fresh one.
func (s *selected) checkObservedZcodePrefixInputs(ctx context.Context, inputs []*wire) error {
	for _, input := range inputs {
		if input == nil || input.path == "" {
			return ErrRecovery
		}
		if input.present {
			if input.version == nil {
				return ErrRecovery
			}
			if err := input.version.Check(ctx, s.home, input.path); err != nil {
				return err
			}
		} else if _, err := s.home.EntryKind(input.path); !recoveryInputMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	prefix := s.zcodePrincipal() + "/.checkpoints/"
	for _, input := range inputs {
		if !input.present || !strings.HasPrefix(input.path, prefix) || path.Base(input.path) != "publication.json" {
			continue
		}
		var p zcodeCheckpointPublication
		name := path.Join(path.Dir(input.path), "checkpoint.json")
		if strictjson.Decode(input.raw, &p) != nil || p.Format != zcodeCheckpointFormat || !s.validCheckpointPublication(name, p.Proof) {
			return ErrRecovery
		}
		var body *wire
		for _, candidate := range inputs {
			if candidate.present && (candidate.path == name || candidate.path == p.Proof.Anchor) {
				if body != nil {
					return ErrRecovery
				}
				body = candidate
			}
		}
		if body == nil || digest(body.raw) != p.SHA256 {
			return ErrRecovery
		}
		if body.path == p.Proof.Anchor {
			if err := s.home.CheckPublicationFile(ctx, p.Proof, p.Proof.Anchor); err != nil {
				return err
			}
			if _, err := s.home.EntryKind(name); !recoveryInputMissing(err) {
				return errors.Join(safeio.ErrChanged, err)
			}
		} else if err := s.home.CheckPublication(ctx, p.Proof); err != nil {
			return err
		}
	}
	return nil
}

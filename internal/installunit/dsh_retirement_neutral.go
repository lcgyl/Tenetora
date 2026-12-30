package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path"

	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const dshNeutralRetirementFormat = "tenetora-go-dsh-neutral-retirement-v1"

type dshNeutralRetirement struct {
	journal *wire
	record  claudeRetirementRecord
}

func (n *dshNeutralRetirement) close() error {
	if n == nil {
		return nil
	}
	n.journal.close()
	return nil
}

// A historical empty After must retain its own proof. Before those anchors
// are cleaned, issue a separate journal/anchor for the SDK-neutral successor.
// Same bytes, a filename or a settled JSON record alone grant no authority.
func (s *selected) prepareDSHNeutralRetirement(ctx context.Context, options Options, original *claudeRetirementRecord, receiptSHA, patchPath string, apply bool) (result *dshNeutralRetirement, returned error) {
	name := path.Join(s.unitDir, "dsh-neutral-retirement.json")
	journal, err := readWire(ctx, s.home, name)
	if err != nil {
		return nil, err
	}
	n := &dshNeutralRetirement{journal: journal}
	defer func() {
		if returned != nil {
			result = nil
		}
		if result == nil {
			returned = errors.Join(returned, n.close())
		}
	}()
	if journal.present {
		r := &n.record
		if err := strictjson.Decode(journal.raw, r); err != nil || r.Format != dshNeutralRetirementFormat ||
			r.Kind != "patch" || !hashPattern.MatchString(r.ReceiptSHA) || !s.validProof(r.Before, patchPath) ||
			r.After != nil && (!s.validProof(*r.After, patchPath) || r.After.Mode != r.Before.Mode || r.After.ParentID != r.Before.ParentID) ||
			r.Detached && (!r.Verified || r.After == nil) || r.Verified && !r.Detached || r.Settled && !r.Verified {
			return nil, errors.Join(ErrRecovery, err)
		}
		bound := r.ReceiptSHA == original.ReceiptSHA && original.After != nil && sameDSHRetirementVersion(r.Before, *original.After)
		if !r.Settled && (!bound || r.ReceiptSHA != receiptSHA) {
			return nil, ErrRecovery
		}
		if bound && !r.Settled {
			if apply && r.After == nil {
				// The journal precedes its link. Until that link exists, only
				// the original live After may authorize completing the anchor.
				_, input, err := s.target.SelectPublicationInput(ctx, r.Before, patchPath, dshintegration.MaxPatchBytes)
				if errors.Is(err, fs.ErrNotExist) && !safeio.HasGateCompletionFailure(err) && !errors.Is(err, safeio.ErrChanged) {
					_, input, err = s.target.SelectPublicationInput(ctx, *original.After, patchPath, dshintegration.MaxPatchBytes)
				}
				if err != nil {
					return nil, err
				}
				_, err = s.target.EnsureJournaledInputAnchor(ctx, patchPath, r.Before.SHA, fs.FileMode(r.Before.Mode), input, &r.Before, nil)
				if err := errors.Join(err, input.Close()); err != nil {
					return nil, err
				}
			}
			return n, nil
		}
	}
	if original.After == nil || original.Verified && !original.Detached {
		return nil, nil
	}
	if !original.Verified && apply {
		if _, err := s.target.RecoverFixedPublication(ctx, original.Before, *original.After); err != nil {
			return nil, err
		}
	}
	// A settled record may have no anchor. Reading detects an invalid empty
	// layer, but must never turn that observation into permission to replace it.
	raw, input, err := s.target.SelectInput(ctx, patchPath, dshintegration.MaxPatchBytes, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	if _, err := dshintegration.NeutralRetiredPatch(raw); err != nil {
		return nil, nil
	}
	if err := s.target.CheckPublication(ctx, *original.After); err != nil {
		return nil, errors.Join(ErrRecovery, errors.New("historical empty DSH layer has no live publication authority; preserved"), err)
	}
	if original.ReceiptSHA != receiptSHA {
		return nil, ErrRecovery
	}
	if !apply {
		return n, nil
	}
	n.record = claudeRetirementRecord{Format: dshNeutralRetirementFormat, ReceiptSHA: receiptSHA, Kind: "patch"}
	_, err = s.target.EnsureJournaledInputAnchor(ctx, patchPath, original.After.SHA, fs.FileMode(original.After.Mode), input, nil, func(proof safeio.PublicationProof) error {
		if !sameDSHRetirementVersion(proof, *original.After) {
			return ErrRecovery
		}
		n.record.Before = proof
		return saveWire(ctx, s.home, name, &n.journal, encode(n.record))
	})
	if err != nil {
		return nil, err
	}
	if err := checkpoint(ctx, options, "dsh-neutral-retirement-anchored"); err != nil {
		return nil, err
	}
	return n, nil
}

func sameDSHRetirementVersion(a, b safeio.PublicationProof) bool {
	return a.Root == b.Root && a.Path == b.Path && a.ParentID == b.ParentID && a.FileID == b.FileID &&
		a.SHA == b.SHA && a.Mode == b.Mode && a.NativeProfile == b.NativeProfile &&
		(a.Generation == b.Generation || b.Generation == "")
}

func (s *selected) finishDSHNeutralRetirement(ctx context.Context, options Options, n *dshNeutralRetirement, patchPath string) (returned error) {
	if n == nil {
		return nil
	}
	r := &n.record
	if !r.Verified {
		raw, input, err := s.target.SelectPublicationAnchorInput(ctx, r.Before, dshintegration.MaxPatchBytes)
		if err != nil {
			return err
		}
		next, projectionErr := dshintegration.NeutralRetiredPatch(raw)
		err = errors.Join(projectionErr, input.Check(ctx, s.target, r.Before.Anchor), input.Close())
		if err != nil || r.After != nil && r.After.SHA != digest(next) {
			return errors.Join(ErrRecovery, err)
		}
		if r.After != nil {
			if _, err := s.target.RecoverFixedPublication(ctx, r.Before, *r.After); err != nil {
				return err
			}
			if err := s.target.CheckPublication(ctx, *r.After); err != nil {
				// An issued proposal may recover by keeping Before. Retain
				// that anchor and retry the same normalization, rather than
				// cleaning the last authority and declaring empty YAML usable.
				if safeio.HasGateCompletionFailure(err) {
					return err
				}
				if err := s.target.CheckPublication(ctx, r.Before); err != nil {
					return err
				}
				if err := s.target.CleanupPublication(ctx, *r.After); err != nil {
					return err
				}
				r.After = nil
				if err := saveWire(ctx, s.home, n.journal.path, &n.journal, encode(r)); err != nil {
					return err
				}
			}
		}
		if r.After == nil {
			_, selected, err := s.target.SelectPublicationInput(ctx, r.Before, patchPath, dshintegration.MaxPatchBytes)
			if err != nil {
				return err
			}
			defer func() { returned = errors.Join(returned, selected.Close()) }()
			if err := s.target.ReplaceInput(ctx, patchPath, r.Before.SHA, fs.FileMode(r.Before.Mode), selected, next, fs.FileMode(r.Before.Mode), dshintegration.MaxPatchBytes, func(proof safeio.PublicationProof) error {
				r.After = &proof
				if err := saveWire(ctx, s.home, n.journal.path, &n.journal, encode(r)); err != nil {
					return err
				}
				return checkpoint(ctx, options, "dsh-neutral-retirement-issued")
			}); err != nil {
				return err
			}
			if err := checkpoint(ctx, options, "dsh-neutral-retirement-published"); err != nil {
				return err
			}
		}
	}
	return s.finishMetadataRetirement(ctx, r, &n.journal, dshintegration.MaxPatchBytes)
}

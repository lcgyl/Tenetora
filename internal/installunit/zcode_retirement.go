package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

const zcodeRetirementFormat = "tenetora-go-zcode-retirement-v1"

type ZCodeRetirement struct {
	Status           string   `json:"status"`
	Documents        []string `json:"documents"`
	Changed          bool     `json:"changed"`
	RecoveryRequired bool     `json:"recovery_required"`
	UnitID           string   `json:"-"`
}

func InspectZCodeRetirement(ctx context.Context, options Options) (ZCodeRetirement, error) {
	return retireZCode(ctx, options, false)
}

func ApplyZCodeRetirement(ctx context.Context, options Options) (ZCodeRetirement, error) {
	return retireZCode(ctx, options, true)
}

func retireZCode(ctx context.Context, options Options, apply bool) (out ZCodeRetirement, returned error) {
	ctx = environmentstatus.EnsureSDKQueryScope(ctx)
	defer func() {
		if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
			out.Status, out.RecoveryRequired = "recovery-required", true
			returned = errors.Join(returned, err)
		}
	}()
	if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
		return out, err
	}
	out = ZCodeRetirement{Status: "unverified", Documents: []string{}}
	options.Tool, options.Scope, options.Action, options.Mode = "zcode", "global", "update", "auto"
	options.RequireFull, options.Force = false, false
	s, err := selectRecoveryAssessmentUnit(ctx, options)
	if err != nil {
		return out, err
	}
	defer s.close()
	if apply {
		s.unlockTarget, err = s.target.LockExisting(ctx, path.Join(s.binding.Target, ".tenetora-install.lock"))
		if err != nil {
			return out, err
		}
		s.unlockHome, err = s.home.LockExisting(ctx, s.unitDir+"/.lock")
		if err != nil {
			return out, err
		}
	}
	current, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return out, err
	}
	defer current.close()
	if !current.present {
		return out, errors.New("ZCode has no authenticated native installation receipt for this home")
	}
	r, err := s.decodeReceipt(current.raw)
	if err != nil || r.ZCode == nil {
		return out, errors.Join(ErrConflict, err)
	}
	out.UnitID = s.binding.UnitID
	receiptDigest := digest(current.raw)
	floor, err := s.floor(ctx)
	if err != nil || floor.Revision != r.Revision || floor.ID != r.TransactionID || floor.ReceiptSHA256 != receiptDigest {
		return out, errors.Join(ErrConflict, err)
	}
	op, err := s.readOperationReadonly(ctx)
	if op != nil {
		defer op.wire.close()
	}
	if err != nil || op == nil || op.Status != "committed" && op.Status != "rolled-back" {
		return out, errors.Join(ErrRecovery, err)
	}
	intent, err := s.zcodeIntentForReceipt(ctx, r)
	if err != nil {
		return out, err
	}
	if err := errors.Join(s.verifyReceiptResources(ctx, r, false), s.verifyZcodeInventory(ctx, r, nil)); err != nil {
		return out, err
	}
	journalName := path.Join(s.unitDir, "zcode-retirement.json")
	journal, err := readWire(ctx, s.home, journalName)
	if err != nil {
		return out, err
	}
	defer func() { journal.close() }()
	names := s.zcodeDocumentNames()
	var record claudeRetirementRecord
	if journal.present {
		if err := strictjson.Decode(journal.raw, &record); err != nil || record.Format != zcodeRetirementFormat ||
			(!record.Settled && record.ReceiptSHA != receiptDigest) || names[record.Kind] == "" ||
			!s.validProof(record.Before, names[record.Kind]) ||
			record.After != nil && !s.validProof(*record.After, names[record.Kind]) ||
			record.Detached && (!record.Verified || record.After == nil) || record.Settled && !record.Verified {
			return out, errors.Join(ErrRecovery, err)
		}
	}
	if journal.present && !record.Settled {
		out.RecoveryRequired = true
		if !apply {
			out.Status = "recovery-required"
			return out, nil
		}
		if !record.Verified {
			if err := s.checkZCodeRetirementRecord(ctx, record, intent); err != nil {
				return out, err
			}
		}
		if err := s.finishMetadataRetirement(ctx, &record, &journal, zcodeintegration.MaxMetadataBytes); err != nil {
			return out, err
		}
		out.Changed = record.Detached
	}

	documents := slices.Clone(intent.Documents)
	slices.SortStableFunc(documents, func(a, b zcodeDocumentIntent) int {
		if a.Kind == b.Kind {
			return 0
		}
		if a.Kind == "registry" {
			return -1
		}
		return 1
	})
	for _, d := range documents {
		doc, err := s.selectZCodeRetirementDocument(ctx, d)
		if err != nil {
			return out, err
		}
		if doc.input == nil {
			continue
		}
		out.Documents = append(out.Documents, doc.kind)
		if apply {
			if err := environmentstatus.SDKQueryRecovery(ctx); err != nil {
				return out, errors.Join(err, doc.input.Close())
			}
			if err := errors.Join(current.version.Check(ctx, s.home, s.currentPath), s.checkRoots(ctx, false)); err != nil {
				return out, errors.Join(err, doc.input.Close())
			}
			out.RecoveryRequired = true
			if err := errors.Join(s.publishZCodeRetirementDocument(ctx, doc, receiptDigest, &journal), doc.input.Close()); err != nil {
				return out, err
			}
			out.Changed = true
		} else if err := doc.input.Close(); err != nil {
			return out, err
		}
	}
	if !apply && len(out.Documents) != 0 {
		out.Status = "ready"
		return out, nil
	}
	for _, d := range intent.Documents {
		doc, err := s.selectZCodeRetirementDocument(ctx, d)
		if err != nil || doc.input != nil {
			if doc.input != nil {
				err = errors.Join(err, doc.input.Close())
			}
			return out, errors.Join(ErrRecovery, err)
		}
	}
	out.Status, out.RecoveryRequired = "detached", false
	return out, nil
}

func zcodeRetiredProjection(kind string, raw, expected []byte) ([]byte, error) {
	managed, _, err := zcodeintegration.SplitMetadata(kind, raw)
	if err != nil {
		return nil, err
	}
	empty := encode(map[string]any{"format": zcodeintegration.MetadataFormat, "kind": kind, "data": map[string]any{}})
	// SplitMetadata and the payload use equivalent JSON with different key
	// order. Normalize the empty projection through the same splitter.
	emptyProjection, _, err := zcodeintegration.SplitMetadata(kind, nil)
	if err != nil {
		return nil, err
	}
	if kind == "registry" {
		count, userOnly, err := zcodeintegration.RegistryIdentityCount(raw)
		if err != nil || !userOnly || count > 1 {
			return nil, errors.Join(ErrConflict, err)
		}
	}
	if bytes.Equal(managed, emptyProjection) {
		return nil, nil
	}
	if !bytes.Equal(managed, expected) {
		return nil, errors.New("ZCode managed metadata changed or belongs to another home")
	}
	if kind == "registry" {
		return zcodeintegration.RetireRegistryMetadata(raw, expected)
	}
	return zcodeintegration.MergeMetadata(kind, raw, empty)
}

func (s *selected) selectZCodeRetirementDocument(ctx context.Context, wanted zcodeDocumentIntent) (doc claudeRetirementDocument, returned error) {
	doc.kind, doc.name = wanted.Kind, wanted.Path
	raw, input, err := s.target.SelectInput(ctx, doc.name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
	if err != nil {
		return doc, err
	}
	defer func() {
		if doc.input == nil {
			returned = errors.Join(returned, input.Close())
		}
	}()
	doc.next, err = zcodeRetiredProjection(doc.kind, raw, wanted.ManagedJSON)
	if err != nil || doc.next == nil {
		return doc, err
	}
	facts, err := input.Facts()
	if err != nil {
		return doc, err
	}
	doc.mode = facts.Mode.Perm()
	if runtime.GOOS == "windows" && doc.mode == 0666 {
		doc.mode = 0600
	}
	doc.input, doc.raw = input, raw
	return doc, nil
}

func (s *selected) publishZCodeRetirementDocument(ctx context.Context, doc claudeRetirementDocument, receiptSHA string, journal **wire) error {
	record := claudeRetirementRecord{Format: zcodeRetirementFormat, ReceiptSHA: receiptSHA, Kind: doc.kind}
	name := (*journal).path
	_, err := s.target.EnsureJournaledInputAnchor(ctx, doc.name, digest(doc.raw), doc.mode, doc.input, nil, func(proof safeio.PublicationProof) error {
		record.Before = proof
		return saveWire(ctx, s.home, name, journal, encode(record))
	})
	if err != nil {
		return err
	}
	if err := s.target.ReplaceInput(ctx, doc.name, record.Before.SHA, doc.mode, doc.input, doc.next, doc.mode, zcodeintegration.MaxMetadataBytes, func(proof safeio.PublicationProof) error {
		record.After = &proof
		if err := saveWire(ctx, s.home, name, journal, encode(record)); err != nil {
			return err
		}
		return checkpoint(ctx, s.options, "zcode-retirement-issued-"+doc.kind)
	}); err != nil {
		return err
	}
	return s.finishMetadataRetirement(ctx, &record, journal, zcodeintegration.MaxMetadataBytes)
}

func (s *selected) checkZCodeRetirementRecord(ctx context.Context, record claudeRetirementRecord, intent *zcodeIntent) error {
	index := slices.IndexFunc(intent.Documents, func(doc zcodeDocumentIntent) bool {
		return doc.Kind == record.Kind && doc.Path == record.Before.Path
	})
	if index < 0 {
		return ErrRecovery
	}
	if record.After == nil {
		_, selected, err := s.target.SelectInput(ctx, record.Before.Path, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
		if err != nil {
			return err
		}
		_, err = s.target.EnsureJournaledInputAnchor(ctx, record.Before.Path, record.Before.SHA, fs.FileMode(record.Before.Mode), selected, &record.Before, nil)
		if err := errors.Join(err, selected.Close()); err != nil {
			return err
		}
	}
	raw, input, err := s.target.SelectPublicationAnchorInput(ctx, record.Before, zcodeintegration.MaxMetadataBytes)
	if err != nil {
		return err
	}
	defer input.Close()
	next, err := zcodeRetiredProjection(record.Kind, raw, intent.Documents[index].ManagedJSON)
	if err != nil || next == nil || record.After != nil && digest(next) != record.After.SHA {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}

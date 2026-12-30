package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type adapterRetirementPolicy struct {
	tool, label     string
	checkReferences func(context.Context, *selected, []string, string) error
}

type adapterRetirementResult struct {
	Status           string `json:"status"`
	Resource         string `json:"resource,omitempty"`
	Changed          bool   `json:"changed"`
	RecoveryRequired bool   `json:"recovery_required"`
	UnitID           string `json:"-"`
}

type adapterRetirementRecord struct {
	Format     string                  `json:"format"`
	ReceiptSHA string                  `json:"receipt_sha256"`
	Adapter    safeio.PublicationProof `json:"adapter"`
	Captured   bool                    `json:"captured"`
	Settled    bool                    `json:"settled"`
}

func retireAdapter(ctx context.Context, options Options, projects []string, apply bool, policy adapterRetirementPolicy) (out adapterRetirementResult, returned error) {
	out = adapterRetirementResult{Status: "unverified"}
	defer func() {
		if returned != nil && out.RecoveryRequired {
			out.Status = "recovery-required"
		}
	}()
	options.Tool, options.Action, options.Mode = policy.tool, "update", "auto"
	options.RequireFull, options.Force = false, false
	if options.Scope == "" {
		options.Scope = "global"
	}
	s, err := selectRecoveryAssessmentUnit(ctx, options)
	if err != nil {
		return out, err
	}
	defer s.close()
	if apply {
		s.unlockRuntime, err = s.home.LockExisting(ctx, "state/go-v1/runtime-owner-"+policy.tool+".lock")
		if err != nil {
			return out, err
		}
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
		return out, errors.New(policy.label + " has no authenticated installation receipt for this home and scope")
	}
	r, err := s.decodeReceipt(current.raw)
	if err != nil {
		return out, err
	}
	receiptSHA := digest(current.raw)
	floor, err := s.floor(ctx)
	if err != nil || floor.Revision != r.Revision || floor.ID != r.TransactionID || floor.ReceiptSHA256 != receiptSHA {
		return out, errors.Join(err, ErrConflict)
	}
	operation, err := s.readOperationReadonly(ctx)
	if operation != nil {
		defer operation.wire.close()
	}
	if err != nil || operation == nil || operation.Status != "committed" && operation.Status != "rolled-back" {
		return out, errors.Join(err, ErrRecovery)
	}
	out.UnitID = s.binding.UnitID
	name := s.primaryRuntimePath()
	out.Resource = filepath.Join(s.target.Path(), filepath.FromSlash(name))
	var proof safeio.PublicationProof
	for _, resource := range r.Resources {
		if resource.Path == name {
			proof = resource
			break
		}
	}
	journalPath := path.Join(s.unitDir, policy.tool+"-retirement.json")
	journal, err := readWire(ctx, s.home, journalPath)
	if err != nil {
		return out, err
	}
	defer func() { journal.close() }()
	format := "tenetora-go-" + policy.tool + "-retirement-v1"
	record := adapterRetirementRecord{}
	if journal.present {
		if err := strictjson.Decode(journal.raw, &record); err != nil || record.Format != format ||
			!hashPattern.MatchString(record.ReceiptSHA) || !s.validProof(record.Adapter, name) || record.Settled && !record.Captured ||
			(record.ReceiptSHA != receiptSHA && !record.Settled) || record.ReceiptSHA == receiptSHA && record.Adapter != proof {
			return out, errors.Join(ErrRecovery, err)
		}
		if record.ReceiptSHA != receiptSHA {
			record = adapterRetirementRecord{}
		}
	}

	if err := policy.checkReferences(ctx, s, projects, out.Resource); err != nil {
		out.RecoveryRequired = record.Format != "" && !record.Settled
		return out, err
	}
	for _, legacy := range s.legacyRuntimePaths() {
		if _, err := s.target.EntryKind(legacy); !errors.Is(err, fs.ErrNotExist) {
			out.RecoveryRequired = record.Format != "" && !record.Settled
			return out, errors.Join(errors.New(policy.label+" legacy adapter still needs ownership review"), err)
		}
	}
	_, entryErr := s.target.EntryKind(name)
	absent := errors.Is(entryErr, fs.ErrNotExist)
	if entryErr != nil && !absent {
		return out, entryErr
	}
	if record.Settled || absent && record.Format == "" {
		if !absent {
			return out, ErrConflict
		}
		out.Status = "detached"
		return out, nil
	}
	if proof.Format == "" {
		return out, errors.New(policy.label + " adapter belongs to another installation")
	}
	if record.Format == "" {
		if err := s.target.CheckPublication(ctx, proof); err != nil {
			return out, err
		}
		out.Status = "ready"
		record = adapterRetirementRecord{Format: format, ReceiptSHA: receiptSHA, Adapter: proof}
	} else {
		out.Status, out.RecoveryRequired = "recovery-required", true
	}
	if !apply {
		return out, nil
	}

	parent, err := s.target.SelectMetadata(ctx, path.Dir(name), safeio.MetadataOwnedDirectory)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	guard := func() error {
		return errors.Join(s.checkRoots(ctx, true), current.version.Check(ctx, s.home, s.currentPath),
			parent.CheckDirectory(ctx, s.target, path.Dir(name)), policy.checkReferences(ctx, s, projects, out.Resource))
	}
	if err := guard(); err != nil {
		return out, err
	}
	if err := saveWire(ctx, s.home, journalPath, &journal, encode(record)); err != nil {
		return out, err
	}
	out.RecoveryRequired = true
	if !record.Captured {
		if err := s.target.CaptureAuthoredJournaledPublication(ctx, proof, maxFileBytes, parent); err != nil {
			return out, err
		}
		out.Changed = true
		if err := checkpoint(ctx, options, policy.tool+"-retirement-after-capture"); err != nil {
			return out, err
		}
		record.Captured = true
		if err := saveWire(ctx, s.home, journalPath, &journal, encode(record)); err != nil {
			return out, err
		}
	}
	if err := guard(); err != nil {
		return out, err
	}
	if _, err := s.target.EntryKind(name); !errors.Is(err, fs.ErrNotExist) {
		return out, errors.Join(ErrConflict, err)
	}
	if err := s.target.CleanupPublication(ctx, proof); err != nil {
		return out, err
	}
	record.Settled = true
	if err := saveWire(ctx, s.home, journalPath, &journal, encode(record)); err != nil {
		return out, err
	}
	out.Status, out.Changed, out.RecoveryRequired = "detached", true, false
	return out, nil
}

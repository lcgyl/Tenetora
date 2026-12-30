package installunit

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const cursorHostRetirementFormat = "tenetora-go-cursor-host-retirement-v1"

type CursorRetirement struct {
	Status           string `json:"status"`
	Resource         string `json:"resource,omitempty"`
	Changed          bool   `json:"changed"`
	RecoveryRequired bool   `json:"recovery_required"`
	UnitID           string `json:"-"`
}

func InspectCursorRetirement(ctx context.Context, options Options, projects []string) (CursorRetirement, error) {
	return retireCursorHost(ctx, options, projects, false)
}

func ApplyCursorRetirement(ctx context.Context, options Options, projects []string) (CursorRetirement, error) {
	return retireCursorHost(ctx, options, projects, true)
}

func retireCursorHost(ctx context.Context, options Options, projects []string, apply bool) (out CursorRetirement, returned error) {
	out = CursorRetirement{Status: "unverified"}
	defer func() {
		if returned != nil && out.RecoveryRequired {
			out.Status = "recovery-required"
		}
	}()
	options.Tool, options.Action, options.Mode = "cursor", "update", "auto"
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
		s.unlockRuntime, err = s.home.LockExisting(ctx, "state/go-v1/runtime-owner-cursor.lock")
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
		return out, errors.New("Cursor has no authenticated installation receipt for this home and scope")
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
	journalPath := path.Join(s.unitDir, "cursor-host-retirement.json")
	journal, err := readWire(ctx, s.home, journalPath)
	if err != nil {
		return out, err
	}
	defer func() { journal.close() }()
	var record claudeRetirementRecord
	if journal.present {
		err = strictjson.Decode(journal.raw, &record)
		if err != nil || record.Format != cursorHostRetirementFormat || record.Kind != "hooks" || !hashPattern.MatchString(record.ReceiptSHA) ||
			(!record.Settled && record.ReceiptSHA != receiptSHA) || !s.validProof(record.Before, name) ||
			record.After != nil && !s.validProof(*record.After, name) || record.Settled && !record.Verified ||
			record.Detached && (!record.Verified || record.After == nil) {
			return out, errors.Join(ErrRecovery, err)
		}
	}
	var owned []byte
	if !runtimeRecordShadow(r.Runtime) {
		owned, err = s.cursorManagedFromReceipt(ctx, r)
		if err != nil {
			return out, err
		}
	}
	guard := func() error {
		return errors.Join(s.checkRoots(ctx, true), current.version.Check(ctx, s.home, s.currentPath))
	}
	if journal.present && !record.Settled {
		out.Status, out.RecoveryRequired = "recovery-required", true
		if !apply {
			return out, nil
		}
		if err := guard(); err != nil {
			return out, err
		}
		if !record.Verified {
			if err := s.verifyCursorHostRetirementBefore(ctx, record, owned); err != nil {
				return out, err
			}
		}
		if err := s.finishMetadataRetirement(ctx, &record, &journal, maxFileBytes); err != nil {
			return out, err
		}
		out.Changed = record.Detached
	}
	doc, err := s.selectCursorHostRetirement(ctx, name, owned)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, doc.input.Close()) }()
	if doc.next == nil {
		out.Status, out.RecoveryRequired = "detached", false
		return out, nil
	}
	out.Status = "ready"
	if !apply {
		return out, nil
	}
	if err := guard(); err != nil {
		return out, err
	}
	record = claudeRetirementRecord{Format: cursorHostRetirementFormat, Kind: "hooks", ReceiptSHA: receiptSHA}
	_, err = s.target.EnsureJournaledInputAnchor(ctx, doc.name, digest(doc.raw), doc.mode, doc.input, nil, func(proof safeio.PublicationProof) error {
		record.Before = proof
		out.RecoveryRequired = true
		return saveWire(ctx, s.home, journalPath, &journal, encode(record))
	})
	if err != nil {
		return out, err
	}
	if err := s.target.ReplaceInput(ctx, name, record.Before.SHA, doc.mode, doc.input, doc.next, doc.mode, maxFileBytes,
		func(proof safeio.PublicationProof) error {
			record.After = &proof
			if err := saveWire(ctx, s.home, journalPath, &journal, encode(record)); err != nil {
				return err
			}
			return checkpoint(ctx, options, "cursor-host-retirement-issued")
		}); err != nil {
		return out, err
	}
	out.Changed = true
	if err := checkpoint(ctx, options, "cursor-host-retirement-published"); err != nil {
		return out, err
	}
	if err := s.finishMetadataRetirement(ctx, &record, &journal, maxFileBytes); err != nil {
		return out, err
	}
	finished, err := s.selectCursorHostRetirement(ctx, name, owned)
	if err != nil || finished.next != nil {
		return out, errors.Join(ErrRecovery, err, finished.input.Close())
	}
	out.Status, out.RecoveryRequired = "detached", false
	return out, finished.input.Close()
}

func (s *selected) selectCursorHostRetirement(ctx context.Context, name string, owned []byte) (doc claudeRetirementDocument, returned error) {
	doc.kind, doc.name = "hooks", name
	raw, input, err := s.target.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	doc.raw, doc.input = raw, input
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, input.Close())
		}
	}()
	facts, err := input.Facts()
	if err != nil {
		return doc, err
	}
	doc.mode = facts.Mode.Perm()
	doc.next, err = cursorRetirementDocument(raw, owned, s.options.Homes.RuntimeHome)
	return doc, errors.Join(err, input.Check(ctx, s.target, name))
}

func cursorRetirementDocument(raw, owned []byte, home string) ([]byte, error) {
	expected, err := cursorintegration.ExpectedDefinitions(home, runtime.GOOS)
	if err != nil {
		return nil, err
	}
	assessment := cursorintegration.AssessConfig(raw, expected)
	if assessment.Reason == "cursor-native-hooks-incomplete" && assessment.NativeEntries == 0 {
		return nil, checkCursorDetachedCommands(raw, home)
	}
	if len(owned) == 0 {
		return nil, errors.New("Cursor shared configuration has no authenticated hook projection")
	}
	merged, err := cursorintegration.RetireRecordedConfig(raw, owned)
	if err != nil {
		return nil, err
	}
	return merged.JSON, checkCursorDetachedCommands(merged.JSON, home)
}

func checkCursorDetachedCommands(raw []byte, home string) error {
	var document map[string]json.RawMessage
	if strictjson.Decode(raw, &document) != nil || document == nil {
		return ErrConflict
	}
	var hooks map[string][]map[string]json.RawMessage
	if json.Unmarshal(document["hooks"], &hooks) != nil || hooks == nil {
		return ErrConflict
	}
	canonical := func(value string) string {
		value = strings.ReplaceAll(value, "\\", "/")
		if runtime.GOOS == "windows" {
			return strings.ToLower(value)
		}
		return value
	}
	prefix := strings.TrimRight(canonical(home), "/") + "/"
	for _, entries := range hooks {
		for _, hook := range entries {
			var command string
			if json.Unmarshal(hook["command"], &command) == nil && strings.Contains(canonical(command), prefix) {
				return errors.New("Cursor user hooks still reference the selected runtime home")
			}
		}
	}
	return nil
}

func (s *selected) verifyCursorHostRetirementBefore(ctx context.Context, record claudeRetirementRecord, owned []byte) (returned error) {
	raw, input, err := s.target.SelectPublicationAnchorInput(ctx, record.Before, maxFileBytes)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, input.Close()) }()
	wanted, err := cursorRetirementDocument(raw, owned, s.options.Homes.RuntimeHome)
	if err != nil || wanted == nil || record.After != nil && record.After.SHA != digest(wanted) {
		return errors.Join(ErrRecovery, err)
	}
	return input.Check(ctx, s.target, record.Before.Anchor)
}

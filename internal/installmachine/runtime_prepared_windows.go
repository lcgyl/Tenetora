package installmachine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type runtimePreparedIssued struct {
	Format      string                            `json:"format"`
	Operation   string                            `json:"operation"`
	Publication safeio.WindowsPreparedPublication `json:"publication"`
}

func runtimePreparedEvent(
	ctx context.Context, selected *restartJournal, before runtimeCopyBefore,
) (*safeio.WindowsPreparedPublication, error) {
	var result *safeio.WindowsPreparedPublication
	laterWrite := false
	for _, event := range selected.events {
		switch event.Phase {
		case "runtime-immutable-issued", "runtime-native-issued", "runtime-final-issued":
			laterWrite = true
		case "runtime-prepared-issued":
			if laterWrite || result != nil ||
				before.Receipt.Format != nativeinstall.ReceiptFormatV2 ||
				before.Native.Prepared.Present {
				return nil, ErrRecovery
			}
			var issued runtimePreparedIssued
			if err := strictjson.DecodeBounded(event.Facts, &issued, MaxUpgradeResultBytes); err != nil {
				return nil, err
			}
			p := issued.Publication
			if issued.Format != windowsRuntimeOwnerFormat ||
				issued.Operation != selected.journal.id ||
				p.Home != before.Native.Home ||
				p.OwnerParentID != selected.journal.proof.ParentID ||
				p.File.Path != safeio.PrivateRuntimePreparedPath ||
				p.File.ParentID != before.Native.Directories[0].ID ||
				p.File.ParentSecurity != before.Native.Directories[0].Security {
				return nil, ErrRecovery
			}
			name := selected.journal.recordPath(
				fmt.Sprintf("event-%08d.json", event.Sequence))
			publication, ok := selected.publications[name]
			if !ok {
				return nil, ErrRecovery
			}
			if err := selected.journal.store.CheckPublication(ctx, publication); err != nil {
				return nil, err
			}
			value := p
			result = &value
		}
	}
	return result, selected.journal.check(ctx)
}

// Existing owner selection already owns both original runtime/parent observers.
// This also preserves strict absence when there was never an extension event.
func checkRuntimePreparedSelection(
	ctx context.Context, owner *runtimeOwnerSelection,
) (*safeio.WindowsPreparedPublication, error) {
	prepared, err := runtimePreparedEvent(ctx, owner.selected, owner.before)
	if err != nil {
		return nil, err
	}
	if err := owner.store.CheckWindowsPreparedBefore(
		ctx, owner.before.Native.Prepared, prepared,
	); err != nil {
		return nil, err
	}
	return prepared, owner.check(ctx)
}

func VerifyWindowsRuntimePrepared(
	ctx context.Context, home string, raw json.RawMessage,
	p safeio.WindowsPreparedPublication, stateID, workerSHA string,
) (returned error) {
	owner, err := selectRuntimeOwner(
		ctx, home, raw, p.Home, p.File.ParentID, stateID, workerSHA, true,
	)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	extension, err := checkRuntimePreparedSelection(ctx, owner)
	if err != nil {
		return err
	}
	if owner.before.Native.Prepared.Present {
		if extension != nil || p.File != owner.before.Native.Prepared.Value ||
			p.OwnerParentID != owner.reference.ParentID {
			return ErrRecovery
		}
	} else if extension == nil || *extension != p {
		return ErrRecovery
	}
	return errors.Join(
		owner.store.CheckWindowsPreparedPublication(ctx, p),
		owner.check(ctx),
	)
}

func (op *runtimeCopyOperation) issuePrepared(
	ctx context.Context, proof *safeio.WindowsPreparedProof,
) error {
	if op.original == nil || op.controller == nil || op.prepared != nil ||
		op.before.Receipt.Format != nativeinstall.ReceiptFormatV2 ||
		op.before.Native.Prepared.Present {
		return ErrRecovery
	}
	p, err := proof.Publication(ctx)
	if err != nil {
		return err
	}
	if p.Home != op.intent.Fingerprint ||
		p.OwnerParentID != op.journal.proof.ParentID ||
		p.File.ParentID != op.intent.Target.TargetID ||
		p.File.Path != safeio.PrivateRuntimePreparedPath {
		return ErrRecovery
	}
	// The candidate may be used here only because the opaque native proof is live.
	if err := errors.Join(
		op.check(ctx), proof.Check(ctx),
		op.controller.CheckBeforeWithPrepared(ctx, op.before.Native, &p),
		op.original.Store.CheckWindowsBeforeReleaseInventory(
			ctx, op.before.Native, op.release),
	); err != nil {
		return err
	}
	if err := op.journal.append(ctx, "runtime-prepared-issued",
		runtimePreparedIssued{windowsRuntimeOwnerFormat, op.journal.id, p},
	); err != nil {
		return err
	}
	name := op.journal.recordPath(
		fmt.Sprintf("event-%08d.json", op.journal.sequence))
	publication, ok := op.journal.publications[name]
	if !ok {
		return ErrRecovery
	}
	if err := op.journal.store.CheckPublication(ctx, publication); err != nil {
		return err
	}
	if err := errors.Join(op.check(ctx), proof.Check(ctx)); err != nil {
		return err
	}
	value := p
	op.prepared = &value // only after the single original event is PUBLIC
	op.original.Prepared = &value
	return nil
}

func runtimeOnlyPreparedEvents(events []machineEvent) bool {
	for _, e := range events {
		if e.Phase != "runtime-prepared-issued" {
			return false
		}
	}
	return true
}

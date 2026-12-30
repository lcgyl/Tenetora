package installunit

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type zcodeTransferSelectionError struct {
	Cause error
	Facts Result
}

func (e *zcodeTransferSelectionError) Error() string { return e.Cause.Error() }
func (e *zcodeTransferSelectionError) Unwrap() error { return e.Cause }

func (s *selected) zcodeTransferPersisted() bool {
	if s.zcode == nil || s.zcode.transfer == nil {
		return false
	}
	t := s.zcode.transfer
	if t.persisted || t.prepared {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	w, err := readWire(ctx, s.home, t.principal+"/"+t.record.intent.ID+"/intent.json")
	if err != nil {
		return true
	}
	defer w.close()
	return w.present && string(w.raw) == string(t.record.raw)
}

func zcodeTransferRequired(result Result, err error) (Result, error) {
	if err == nil {
		err = ErrRecovery
	}
	result.Status, result.RecoveryRequired = "RECOVERY_REQUIRED", true
	result.Error = err.Error()
	return result, err
}

// Cancellation cannot turn an already observed commit into an abort. This
// bounded fallback only reads private decision metadata; it neither cleans
// targets nor invents a fresh durability confirmation.
func (s *selected) observeZcodeTransferCommit(result Result) Result {
	if result.OperationCommitted {
		return result
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	floor, err := s.floor(ctx)
	if err != nil || floor.Revision == 0 {
		return result
	}
	w, err := readWire(ctx, s.home, s.currentPath)
	if err != nil {
		return result
	}
	defer w.close()
	r, err := s.decodeReceipt(w.raw)
	if err != nil || floor.ID != r.TransactionID || floor.ReceiptSHA256 != digest(w.raw) || r.Source != s.zcode.transfer.record.intent.Source {
		return result
	}
	iw, err := readWire(ctx, s.home, s.intentPath(r.TransactionID))
	if err != nil {
		return result
	}
	defer iw.close()
	tw, err := readWire(ctx, s.home, s.terminalPath(r.TransactionID))
	if err != nil {
		return result
	}
	defer tw.close()
	i, err := s.decodeIntent(iw.raw, r.TransactionID)
	if err != nil {
		return result
	}
	t, err := s.decodeTerminal(tw.raw, r.TransactionID, i, digest(iw.raw))
	if err != nil || t.Status != "committed" || t.ReceiptSHA256 != digest(w.raw) {
		return result
	}
	result.OperationCommitted = true
	if result.TransactionID == "" {
		result.TransactionID = r.TransactionID
	}
	return result
}

func closeTransferWire(w *wire) error {
	if w == nil || w.version == nil {
		return nil
	}
	v := w.version
	w.version = nil
	return v.Close()
}

// Preserve publication facts even if releasing a selected input fails. The
// caller still receives an error and must retain its recovery obligation.
func saveTransferWire(ctx context.Context, store *safeio.Store, name string, previous **wire, content []byte) error {
	if len(content) > maxMetadataBytes {
		return ErrConflict
	}
	if *previous == nil {
		w, err := readWire(ctx, store, name)
		if err != nil {
			return err
		}
		*previous = w
	}
	w := *previous
	if w.version != nil {
		if err := w.version.Check(ctx, store, name); err != nil {
			return err
		}
	}
	var err error
	if w.present {
		err = store.ReplaceInput(ctx, name, digest(w.raw), 0600, w.version, content, 0600, maxMetadataBytes)
	} else {
		err = store.PublishModeContext(ctx, name, content, 0600)
	}
	if err != nil {
		return err
	}
	closeErr := closeTransferWire(w)
	*previous = nil
	fresh, readErr := readWire(ctx, store, name)
	if readErr != nil {
		return errors.Join(closeErr, readErr)
	}
	*previous = fresh
	return errors.Join(closeErr, store.ConfirmFileDurable(ctx, name, digest(content), maxMetadataBytes))
}

// Transfer requests retain two sets of roots/inputs. Their release errors are
// part of the same tail result contract, after the final settlement fence.
func (s *selected) closeZcodeResources() error {
	if s == nil {
		return nil
	}
	var out error
	join := func(err error) { out = errors.Join(out, err) }
	if z := s.zcode; z != nil {
		if t := z.transfer; t != nil {
			z.transfer = nil
			if t.unlock != nil {
				join(t.unlock())
				t.unlock = nil
			}
			join(closeTransferWire(t.progress))
			for _, w := range t.wires {
				join(closeTransferWire(w))
			}
			for _, w := range t.issued {
				join(closeTransferWire(w.wire))
			}
			for _, input := range t.registryInputs {
				join(input.close())
			}
			if c := t.oldController; c != nil {
				if c.unit != nil {
					join(c.unit.Close())
					c.unit = nil
				}
				if c.transactions != nil {
					join(c.transactions.Close())
					c.transactions = nil
				}
				for _, w := range c.inputs {
					join(closeTransferWire(w))
				}
			}
			join(t.old.closeZcodeResources())
		}
		for _, d := range z.documents {
			if d.version != nil {
				join(d.version.Close())
				d.version = nil
			}
		}
		if z.sdkInput != nil {
			join(z.sdkInput.Close())
			z.sdkInput = nil
		}
		if z.sdkStore != nil {
			join(z.sdkStore.Close())
			z.sdkStore = nil
		}
	}
	if s.unlockHome != nil {
		join(s.unlockHome())
		s.unlockHome = nil
	}
	if s.unlockTarget != nil {
		join(s.unlockTarget())
		s.unlockTarget = nil
	}
	join(s.source.Close())
	if s.homeRoot != nil {
		join(s.homeRoot.Close())
		s.homeRoot = nil
	}
	if s.targetRoot != nil {
		join(s.targetRoot.Close())
		s.targetRoot = nil
	}
	if s.home != nil {
		join(s.home.Close())
		s.home = nil
	}
	if s.target != nil {
		join(s.target.Close())
		s.target = nil
	}
	return out
}

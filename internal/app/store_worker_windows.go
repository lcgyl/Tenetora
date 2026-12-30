//go:build windows

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// This private process continuation has no public parser or help surface.
// Arguments remain untrusted locators; the native runner authenticates its
// actual image, inherited original parent handle and pending transaction.
func runNativeStoreWorker(ctx context.Context, args []string, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 || args[0] != "__native-store-worker" {
		return false, 0
	}
	if len(args) != 5 {
		return true, setupRuntimeError(stdout, stderr, true, errors.New("invalid private runtime continuation arguments"))
	}
	ctx, gate, ownerErr := withNativeStoreWorkerAuthority(ctx, args[1])
	if ownerErr != nil {
		return true, setupRuntimeError(stdout, stderr, true, ownerErr)
	}
	result, err := nativeinstall.RunStoreHandoff(ctx, args[1], args[2], args[3], args[4], gate)
	if err != nil {
		return true, setupRuntimeResultError(stdout, stderr, true, result, err)
	}
	runtime, ref, bindingErr := ctx.Value(nativeWorkerBindingKey{}).(func() (bool, json.RawMessage, error))()
	if bindingErr != nil {
		return true, setupRuntimeResultError(stdout, stderr, true, result, bindingErr)
	}
	if runtime {
		var err error
		result, err = installmachine.CompleteWindowsRuntimeCopy(ctx, args[1], ref, result)
		if err != nil {
			return true, setupRuntimeResultError(stdout, stderr, true, result, err)
		}
	} else if machine, err := installmachine.CompleteWindowsUpgrade(ctx, args[1], result); err != nil {
		return true, setupRuntimeResultError(stdout, stderr, true, result, &machineUpgradeCompletionError{cause: err, result: machine})
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return true, 1
	}
	return true, 0
}

// Each worker invocation owns one binding. Capture only after the complete
// Enter verifier, including final checks and closes, has succeeded.
func withNativeStoreWorkerAuthority(ctx context.Context, home string) (context.Context, safeio.WindowsStoreActivationGate, error) {
	var mu sync.Mutex
	var reference json.RawMessage
	var runtimeOwner bool
	var entered safeio.WindowsHandoffPublication
	var recorder func(context.Context, *safeio.WindowsStoreFinalProof) error
	ctx = context.WithValue(ctx, nativeWorkerBindingKey{}, func() (bool, json.RawMessage, error) {
		mu.Lock()
		defer mu.Unlock()
		if reference == nil {
			return false, nil, safeio.ErrChanged
		}
		return runtimeOwner, bytes.Clone(reference), nil
	})
	ctx, err := safeio.WithWindowsHandoffAuthority(ctx, safeio.WindowsHandoffAuthority{Verify: func(checkCtx context.Context, owner json.RawMessage, p safeio.WindowsHandoffPublication, purpose safeio.WindowsHandoffCheckPurpose) error {
		runtime, err := nativeWorkerRuntimeDomain(owner)
		if err != nil {
			return err
		}
		if runtime {
			err = installmachine.VerifyWindowsRuntimeHandoff(checkCtx, home, owner, p, purpose)
		} else {
			err = installmachine.VerifyWindowsHandoffOwner(checkCtx, home, owner, p, purpose)
		}
		if err != nil {
			return err
		}
		if purpose == safeio.WindowsHandoffEnterCheck {
			mu.Lock()
			defer mu.Unlock()
			if reference != nil && (!bytes.Equal(reference, owner) || entered != p) {
				return safeio.ErrChanged
			}
			if reference == nil {
				reference = bytes.Clone(owner)
				entered = p
				runtimeOwner = runtime
			}
		}
		return nil
	}, Settle: func(checkCtx context.Context, owner json.RawMessage, p safeio.WindowsHandoffPublication, spent int64) error {
		mu.Lock()
		ref, bound, runtime := bytes.Clone(reference), entered, runtimeOwner
		mu.Unlock()
		if ref == nil || !bytes.Equal(ref, owner) || bound != p {
			return safeio.ErrChanged
		}
		if runtime {
			return installmachine.SettleWindowsRuntimeWait(checkCtx, home, ref, p, spent)
		}
		return installmachine.SettleWindowsHandoffWait(checkCtx, home, ref, p, spent)
	}})
	if err != nil {
		return ctx, nil, err
	}
	gate := func(gateCtx context.Context, manifest string) (func() error, func() error, error) {
		mu.Lock()
		ref := bytes.Clone(reference)
		bound := entered
		runtime := runtimeOwner
		mu.Unlock()
		if ref == nil {
			return nil, nil, safeio.ErrChanged
		}
		var check func() error
		var issue func(context.Context, *safeio.WindowsStoreFinalProof) error
		var close func() error
		var err error
		if runtime {
			check, issue, close, err = installmachine.WindowsRuntimeActivationGate(gateCtx, home, manifest, ref, bound)
		} else {
			check, issue, close, err = installmachine.WindowsUpgradeActivationGateWithFinalRecorder(gateCtx, home, manifest, ref, bound)
		}
		if err != nil {
			return nil, nil, err
		}
		mu.Lock()
		if recorder != nil {
			mu.Unlock()
			return nil, nil, errors.Join(safeio.ErrChanged, close())
		}
		recorder = issue
		mu.Unlock()
		return check, func() error { mu.Lock(); recorder = nil; mu.Unlock(); return close() }, nil
	}
	ctx, err = safeio.WithWindowsStoreTransactionAuthority(ctx, safeio.WindowsStoreTransactionAuthority{Verify: func(checkCtx context.Context, p safeio.WindowsStoreTransactionPublication) error {
		mu.Lock()
		ref := bytes.Clone(reference)
		bound := entered
		mu.Unlock()
		if ref == nil || bound.Home != p.Home || bound.RootID != p.RootID || bound.StateID != p.StateID || bound.Operation != p.Operation || bound.RecordSHA256 != p.RecordSHA256 || bound.WorkerID != p.WorkerID || bound.WorkerSHA256 != p.WorkerSHA256 {
			return safeio.ErrChanged
		}
		runtime, err := nativeWorkerRuntimeDomain(ref)
		if err != nil {
			return err
		}
		if runtime {
			return installmachine.VerifyWindowsRuntimeNative(checkCtx, home, ref, p)
		}
		return installmachine.VerifyWindowsStoreTransactionOwner(checkCtx, home, ref, p)
	}, IssueFinal: func(checkCtx context.Context, proof *safeio.WindowsStoreFinalProof) error {
		mu.Lock()
		issue := recorder
		mu.Unlock()
		if issue == nil {
			return safeio.ErrChanged
		}
		return issue(checkCtx, proof)
	}, VerifyFinal: func(checkCtx context.Context, p safeio.WindowsStoreFinalPublication) error {
		mu.Lock()
		ref := bytes.Clone(reference)
		bound := entered
		mu.Unlock()
		if ref == nil || bound.Home != p.Transaction.Home || bound.RootID != p.Transaction.RootID || bound.StateID != p.Transaction.StateID || bound.Operation != p.Transaction.Operation || bound.RecordSHA256 != p.Transaction.RecordSHA256 || bound.WorkerID != p.Transaction.WorkerID || bound.WorkerSHA256 != p.Transaction.WorkerSHA256 {
			return safeio.ErrChanged
		}
		runtime, err := nativeWorkerRuntimeDomain(ref)
		if err != nil {
			return err
		}
		if runtime {
			return installmachine.VerifyWindowsRuntimeFinal(checkCtx, home, ref, p)
		}
		return installmachine.VerifyWindowsFinalOwner(checkCtx, home, ref, p)
	}})
	return ctx, gate, err
}

type nativeWorkerBindingKey struct{}

// The format chooses one complete protocol. Validation errors never select
// another owner domain; capture still waits for the full Enter verification.
func nativeWorkerRuntimeDomain(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 || len(raw) > 32768 {
		return false, safeio.ErrChanged
	}
	var fields map[string]json.RawMessage
	if err := strictjson.DecodeBounded(raw, &fields, 32768); err != nil {
		return false, err
	}
	var format string
	if err := strictjson.Decode(fields["format"], &format); err != nil {
		return false, err
	}
	switch format {
	case installmachine.WindowsRuntimeOwnerFormatForDispatch():
		return true, nil
	case installmachine.WindowsMachineOwnerFormatForDispatch():
		return false, nil
	default:
		return false, safeio.ErrChanged
	}
}

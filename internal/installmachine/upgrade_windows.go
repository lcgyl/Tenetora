//go:build windows

package installmachine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// WindowsUpgradeActivationGate runs in the native continuation after the
// original launcher exits and before the first fixed runtime publication.
func WindowsUpgradeActivationGate(ctx context.Context, home, manifest string) (func() error, func() error, error) {
	check, _, close, err := windowsUpgradeActivationGate(ctx, home, manifest, nil, safeio.WindowsHandoffPublication{})
	return check, close, err
}

// The final recorder exists only under this actual original coordinator lease.
// It does not take a second lease or grant permission to create a transaction.
func WindowsUpgradeActivationGateWithFinalRecorder(ctx context.Context, home, manifest string, owner json.RawMessage, entered safeio.WindowsHandoffPublication) (func() error, func(context.Context, *safeio.WindowsStoreFinalProof) error, func() error, error) {
	if len(owner) == 0 {
		return nil, nil, nil, ErrRecovery
	}
	return windowsUpgradeActivationGate(ctx, home, manifest, owner, entered)
}
func windowsUpgradeActivationGate(ctx context.Context, home, manifest string, owner json.RawMessage, entered safeio.WindowsHandoffPublication) (check func() error, record func(context.Context, *safeio.WindowsStoreFinalProof) error, close func() error, returned error) {
	if len(owner) > 32768 {
		return nil, nil, nil, ErrRecovery
	}
	owner = bytes.Clone(owner)
	var reference windowsMachineHandoffRef
	if len(owner) != 0 {
		if err := strictjson.DecodeBounded(owner, &reference, 32768); err != nil {
			return nil, nil, nil, err
		}
	}

	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return nil, nil, nil, err
	}
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if os.IsNotExist(err) {
		return nil, nil, nil, target.Close()
	}
	if err != nil {
		return nil, nil, nil, errors.Join(err, target.Close())
	}
	var gateMu sync.RWMutex
	var closed bool
	var closeErr error
	var held bool
	var reservation *upgradeReservation
	var selected *restartJournal
	release := func() error {
		gateMu.Lock()
		defer gateMu.Unlock()
		if closed {
			return closeErr
		}
		closed = true
		closeErr = errors.Join(selected.close(), reservation.close(), lease.Close(), target.Close())
		return closeErr
	}
	defer func() {
		if !held {
			returned = errors.Join(returned, release())
		}
	}()
	if err := requireNoRuntimePending(ctx, lease); err != nil {
		return nil, nil, nil, err
	}
	reservation, err = readUpgradeReservation(ctx, lease)
	if err != nil || reservation == nil {
		return nil, nil, nil, errors.Join(ErrRecovery, err)
	}
	if manifest != reservation.identity.TargetManifest {
		return nil, nil, nil, ErrRecovery
	}
	issued := false
	for _, event := range reservation.selected.events {
		var value string
		if event.Phase == "upgrade-windows-native-issued" && strictjson.Decode(event.Facts, &value) == nil && value == manifest {
			issued = true
		}
	}
	selected, err = selectRestartJournal(ctx, lease.ControlStore(), lease.ControlPrefix(), lease.CheckControlPath)
	if err != nil || selected == nil || !issued || selected.terminal != nil || selected.terminalProposal != nil {
		return nil, nil, nil, errors.Join(ErrRecovery, err)
	}
	grant, err := activationGrant(selected.events)
	if err != nil || grant == nil || grant.Manifest != manifest || grant.Reservation != reservation.selected.journal.id {
		return nil, nil, nil, errors.Join(ErrRecovery, err)
	}
	options := reservedWindowsOptions(reservation.selected.intent.Request)
	if err := selected.intent.matchRequest(options); err != nil {
		return nil, nil, nil, err
	}
	if err := grant.checkHookSnapshots(options, selected); err != nil {
		return nil, nil, nil, err
	}

	baseCheck := func(checkCtx context.Context) error {
		if err := errors.Join(lease.Check(checkCtx), selected.journal.check(checkCtx), reservation.selected.journal.check(checkCtx)); err != nil {
			return err
		}
		if len(owner) != 0 {
			if err := VerifyWindowsHandoffOwner(checkCtx, home, owner, entered, safeio.WindowsHandoffEnterCheck); err != nil {
				return err
			}
			appRef, err := windowsOriginalJournalRef(selected.journal)
			if err != nil {
				return err
			}
			resRef, err := windowsOriginalJournalRef(reservation.selected.journal)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(appRef, reference.Application) || !reflect.DeepEqual(resRef, reference.Reservation) {
				return ErrRecovery
			}
			for _, reader := range []*restartJournal{selected, reservation.selected} {
				if reader.terminalProposal != nil {
					return ErrRecovery
				}
				pending, err := lease.ControlStore().PendingFixedPublication(checkCtx, reader.journal.slotName)
				if err != nil || pending {
					return errors.Join(ErrRecovery, err)
				}
				for _, publication := range reader.publications {
					if err := lease.ControlStore().CheckPublication(checkCtx, publication); err != nil {
						return err
					}
				}
			}
		}
		return checkUpgradeProjection(checkCtx, reservation, Request{Options: options}, *grant)
	}
	check = func() error {
		gateMu.RLock()
		defer gateMu.RUnlock()
		if closed {
			return ErrRecovery
		}
		return baseCheck(ctx)
	}
	if err := check(); err != nil {
		return nil, nil, nil, err
	}
	if len(owner) != 0 {
		record = func(recordCtx context.Context, proof *safeio.WindowsStoreFinalProof) error {
			gateMu.Lock()
			defer gateMu.Unlock()
			if closed {
				return ErrRecovery
			}
			return recordWindowsNativeFinal(recordCtx, home, owner, selected.journal, baseCheck, proof)
		}
	}
	held = true
	return check, record, release, nil
}

// ActivateWindowsUpgrade is the activation stage of the original launcher
// process. The target worker has already prepared every machine participant.
func ActivateWindowsUpgrade(ctx context.Context, o installplan.Options, auth UpgradeAuthorization, directory, manifest string) (result Result, returned error) {
	selected, err := installunit.SelectMachineUpgradeBundle(ctx, directory, manifest)
	if err != nil {
		return Result{}, err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	req := &upgradeOperation{authorization: auth, source: selected, manifest: manifest, directory: directory, nativeCaller: true}
	return Execute(ctx, Request{Options: o, Now: o.Now, upgrade: req})
}

// CompleteWindowsUpgrade is called only after the native store finishes its
// inherited-process handoff. A non-upgrade store continuation has no matching
// reservation and retains its existing behavior.
func CompleteWindowsUpgrade(ctx context.Context, home string, native nativeinstall.Result) (result Result, returned error) {
	o, manifest, handled, err := windowsUpgradeCompletionOptions(ctx, home, native)
	if err != nil || !handled {
		return result, err
	}
	stage := filepath.Join(home, "releases", native.ReleaseID)
	source, err := installunit.SelectMachineUpgradeSource(ctx, stage, manifest)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, source.Close()) }()
	req := &upgradeOperation{source: source, manifest: manifest, directory: stage,
		nativeCaller: true, nativeCompletion: &native}
	result, err = Execute(ctx, Request{Options: o, Now: o.Now, upgrade: req})
	if err == nil && (!result.Committed || !result.Durable || result.RecoveryRequired) {
		err = ErrRecovery
	}
	return result, err
}

func windowsUpgradeCompletionOptions(ctx context.Context, home string, native nativeinstall.Result) (_ installplan.Options, _ string, handled bool, returned error) {
	target, err := installcoord.Capture(ctx, home)
	if err != nil {
		return installplan.Options{}, "", false, err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if os.IsNotExist(err) {
		return installplan.Options{}, "", false, nil
	}
	if err != nil {
		return installplan.Options{}, "", false, err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	reservation, err := readUpgradeReservation(ctx, lease)
	if err != nil || reservation == nil {
		return installplan.Options{}, "", reservation != nil, err
	}
	defer func() { returned = errors.Join(returned, reservation.close()) }()
	manifest := reservation.identity.TargetManifest
	if native.ReleaseID != reservation.identity.TargetVersion+"-"+manifest {
		return installplan.Options{}, "", true, ErrRecovery
	}
	return reservedWindowsOptions(reservation.selected.intent.Request), manifest, true, nil
}

func reservedWindowsOptions(r restartRequest) installplan.Options {
	o := installplan.Options{Root: r.Root, Homes: r.Homes, Tools: r.Tools, Scope: r.Scope, Existing: r.Existing,
		Action: r.Action, Version: r.Version, Mode: r.Mode, Force: r.Force, AllowSkillsOnly: r.AllowSkillsOnly,
		RequireFull: r.RequireFull, PruneShadowed: r.PruneShadowed, CodexHooks: r.CodexHooks,
		AllowTrackedCodexHooks: r.AllowTrackedCodexHooks, Now: r.Now, Environment: map[string]string{}}
	for _, row := range os.Environ() {
		if key, value, ok := strings.Cut(row, "="); ok {
			o.Environment[key] = value
		}
	}
	return o
}

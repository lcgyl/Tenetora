//go:build windows

package nativeinstall

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func windowsStoreOutcome(native safeio.WindowsReleaseStoreOutcome) StoreOutcome {
	recoveryPath := native.RecoveryPath
	if recoveryPath == "" && native.RecoveryRequired {
		recoveryPath = StoreTransactionPath
	}
	return StoreOutcome{SourceVerified: native.SourceVerified, TargetWrites: native.TargetWrites, ReleasePublished: native.ReleasePublished, Published: native.Published, Committed: native.Committed, Durable: native.Durable, RecoveryRequired: native.RecoveryRequired || native.MaybeCreated, Phase: native.Phase, RecoveryPath: recoveryPath}
}
func windowsStoreResult(b Bundle, status string, out StoreOutcome) Result {
	r := result(b, status)
	out.SourceVerified = true
	r.StoreStatePath = StoreStatePath
	r.StoreOutcome = &out
	return r
}

type windowsStoreInstallHooks struct{ phase func(string) error }

func installStoreWindows(ctx context.Context, source, home, expected string, beforeActivate func() error, hooks *windowsStoreInstallHooks) (Result, error) {
	return installStoreWindowsWithPolicy(ctx, source, home, expected, beforeActivate, hooks, false)
}
func installStoreWindowsWithPolicy(ctx context.Context, source, home, expected string, beforeActivate func() error, hooks *windowsStoreInstallHooks, keepCurrent bool) (returned Result, returnedErr error) {
	resume, resuming := ctx.Value(windowsCopyBeforeResumeKey{}).(WindowsCopyBeforeResume)
	out := StoreOutcome{Phase: "source-verify"}
	defer func() {
		if returnedErr != nil {
			out.Durable = false
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = returned.StoreOutcome.RecoveryRequired || returned.StoreOutcome.TargetWrites
				out = *returned.StoreOutcome
			}
			returnedErr = storeFailure(out, returnedErr)
		}
	}()
	phase := func(name string) error {
		out.Phase = name
		if hooks != nil && hooks.phase != nil {
			return hooks.phase(name)
		}
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	bundle, err := Verify(source, expected)
	if err != nil {
		return Result{}, err
	}
	out.SourceVerified = true
	abs, err := filepath.Abs(home)
	if err != nil {
		return Result{}, err
	}
	parent, err := safeio.Open(filepath.Dir(abs))
	if err != nil {
		return Result{}, errors.New("runtime home parent must already exist")
	}
	defer func() {
		if e := parent.Close(); e != nil {
			out.Durable = false
			returnedErr = errors.Join(returnedErr, e)
		}
	}()
	leaf := filepath.Base(abs)
	final := filepath.Join(parent.Path(), leaf)
	var issuedRootID string
	_, entryErr := parent.EntryKind(leaf)
	startedExisting := entryErr == nil
	if resuming && !startedExisting {
		return Result{}, safeio.ErrChanged
	}
	if err = entryErr; errors.Is(err, fs.ErrNotExist) {
		image, e := windowsRuntimeImage(bundle, digest([]byte(final)))
		if e != nil {
			return Result{}, e
		}
		publication, _ := ctx.Value(freshPublisherKey{}).(freshPublisher)
		if publication.previous != nil && publication.previous.Stage == "" {
			return Result{}, safeio.ErrChanged
		}
		var authorize func(safeio.WindowsRuntimePublication) error
		if publication.issue != nil {
			authorize = func(proof safeio.WindowsRuntimePublication) error {
				if err := publication.issue(FreshPublication{RootID: proof.RootID, ManifestSHA256: expected, Stage: proof.Stage, StageSHA256: proof.StageSHA256}); err != nil {
					return err
				}
				issuedRootID = proof.RootID
				return nil
			}
		}
		var native safeio.WindowsReleaseStoreOutcome
		if previous := publication.previous; previous != nil && previous.Stage != "" {
			if previous.ManifestSHA256 != expected {
				return Result{}, safeio.ErrChanged
			}
			native, e = parent.ResumeWindowsReleaseStoreFresh(ctx, leaf, image, safeio.WindowsRuntimePublication{RootID: previous.RootID, Stage: previous.Stage, StageSHA256: previous.StageSHA256}, beforeActivate)
			issuedRootID = previous.RootID
		} else {
			_, native, e = parent.PublishWindowsReleaseStoreFresh(ctx, leaf, image, beforeActivate, authorize)
		}
		out = windowsStoreOutcome(native)
		out.SourceVerified = true
		if e != nil {
			return windowsStoreResult(bundle, "error", out), e
		}
	} else if err != nil {
		return Result{}, err
	}
	s, err := safeio.Open(final)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if e := s.Close(); e != nil {
			out.Durable = false
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = true
			}
			returnedErr = errors.Join(returnedErr, e)
		}
	}()
	if issuedRootID != "" {
		// The originally absent name is now the exact authorized image.
		// Conversion to the store format must still see that same root.
		beforeActivate = func() error {
			facts, err := s.NamespaceFacts(ctx)
			if err != nil || len(facts) == 0 || facts[0].NativeID != issuedRootID {
				return errors.Join(safeio.ErrChanged, err)
			}
			return nil
		}
		if err := beforeActivate(); err != nil {
			return windowsStoreResult(bundle, "error", out), err
		}
	}
	ownerHooks, ownedCopy := ctx.Value(windowsStoreOwnerKey{}).(WindowsStoreOwnerHooks)
	if ownedCopy {
		next, observed, handled, observeErr := ownerHooks.Observe(ctx, s, bundle)
		if handled || observeErr != nil {
			return observed, observeErr
		}
		ctx = next
	}
	selections := []*safeio.WindowsReleaseStorePrevious{}
	defer func() {
		for _, p := range selections {
			if e := p.Close(); e != nil {
				out.Durable = false
				returnedErr = errors.Join(returnedErr, e)
			}
		}
	}()
	// Select the original Before before strict ownership inspection. This
	// preflight grants no immutable-version/publication decision across a wait.
	var initial *safeio.WindowsReleaseStorePrevious
	_, _, pending, err := s.WindowsStorePendingIdentity(ctx)
	if err != nil {
		return Result{}, err
	}
	if !pending {
		initial, err = s.SelectWindowsReleaseStorePrevious(ctx)
		if err != nil {
			return Result{}, err
		}
		selections = append(selections, initial)
		if resuming {
			if e := checkWindowsCopyResumeSelection(ctx, s, initial, resume, bundle); e != nil {
				return windowsStoreResult(bundle, "resume-before-rejected", out), e
			}
		} else {
			_, r, e := InspectContext(ctx, final)
			if e != nil {
				return Result{}, errors.Join(errors.New("existing legacy, foreign or modified home is preserved; explicit reinstallation is required"), e)
			}
			if r.Format != ReceiptFormatV2 && r.Format != ReceiptFormatV3 {
				return Result{}, errors.New("existing legacy runtime is preserved; explicit reinstallation is required")
			}
			if r.Format == ReceiptFormatV3 && r.Activation != StoreActivationWindows {
				return Result{}, errors.New("existing activation differs from the Windows copy store")
			}
			if keepCurrent && r.ManifestSHA256 != expected {
				return windowsStoreResult(bundle, "error", out), errBootstrapReleaseChange
			}
		}
		if e := initial.Check(ctx); e != nil {
			return Result{}, e
		}
	}
	if err = phase("preflight-complete"); err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	if err = phase("domain-lock-requested"); err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	controller, prepared, err := s.BeginWindowsReleaseStore(ctx, initial)
	old := out
	out = windowsStoreOutcome(prepared)
	out.SourceVerified = true
	out.TargetWrites = out.TargetWrites || old.TargetWrites
	out.ReleasePublished = out.ReleasePublished || old.ReleasePublished
	out.Published = out.Published || old.Published
	out.Committed = out.Committed || old.Committed
	if err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	closeController := func() error {
		if controller == nil {
			return nil
		}
		_, e := controller.Close()
		controller = nil
		return e
	}
	defer func() {
		if e := closeController(); e != nil {
			out.Durable = false
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = true
			}
			returnedErr = errors.Join(returnedErr, e)
		}
	}()
	if err = phase("domain-locked"); err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	// The SAME held domain exclusion covers pending recovery, fresh ownership
	// validation of the retained actual initial Before, version/capacity recheck,
	// immutable publication and activation. No replacement witness is adopted.
	id, sha, pending, err := s.WindowsStorePendingIdentity(ctx)
	if err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	if resuming && pending {
		return windowsStoreResult(bundle, "resume-native-pending", out), safeio.ErrChanged
	}
	releaseProofs := []*safeio.WindowsReleaseStoreReleaseProof{}
	status := "installed"
	if pending {
		if keepCurrent {
			if e := CheckMachineActivationOrigin(ctx, final, expected, expected); e != nil {
				out.RecoveryRequired, out.RecoveryPath = true, StoreTransactionPath
				return windowsStoreResult(bundle, "error", out), errors.Join(errBootstrapReleaseChange, e)
			}
		}
		if id != releaseID(bundle) || sha != expected {
			return windowsStoreResult(bundle, "error", out), errors.New("pending native transaction belongs to another explicitly requested source; preserved")
		}
		stored, e := readStoredRelease(ctx, s, id)
		if e != nil || stored.ManifestSHA256 != expected {
			return windowsStoreResult(bundle, "error", out), errors.Join(errors.New("pending source differs from the explicit authenticated bundle"), e)
		}
	} else {
		if initial == nil {
			return windowsStoreResult(bundle, "error", out), errors.New("pending operation changed during domain wait; repeat the same explicit setup to select a new original")
		}
		before := initial
		var installed Bundle
		var r Receipt
		var e error
		if resuming {
			installed, r, e = inspectWindowsCopyResumeBefore(ctx, s, controller, resume, bundle)
		} else {
			installed, r, e = InspectContext(ctx, final)
		}
		if e != nil {
			return windowsStoreResult(bundle, "error", out), errors.Join(errors.New("queued target ownership changed or contains foreign data; preserved"), e)
		}
		if r.Format != ReceiptFormatV2 && r.Format != ReceiptFormatV3 || r.Format == ReceiptFormatV3 && r.Activation != StoreActivationWindows {
			return windowsStoreResult(bundle, "error", out), errors.New("queued target is not an owned Windows native runtime")
		}
		if keepCurrent && r.ManifestSHA256 != expected {
			return windowsStoreResult(bundle, "error", out), errBootstrapReleaseChange
		}
		if e = controller.BindBefore(ctx, before); e != nil {
			return windowsStoreResult(bundle, "error", out), e
		}
		if ownedCopy {
			if !startedExisting {
				return windowsStoreResult(bundle, "error", out), errors.New("original runtime copy binder requires its existing inspected root")
			}
			baseline, e := controller.BeforePublication(ctx)
			if e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			original := WindowsStoreOriginal{Store: s, Previous: before, Controller: controller, Installed: installed, Receipt: r, Desired: bundle, Before: baseline, CheckBefore: func(checkCtx context.Context) error { return controller.BindBefore(checkCtx, before) }}
			ctx, e = ownerHooks.Bind(ctx, original)
			if e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
		}
		if r.Format == ReceiptFormatV2 {
			oldImage, e := windowsRuntimeImage(installed, s.Fingerprint())
			if e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			var proof *safeio.WindowsReleaseStoreReleaseProof
			if resuming {
				proof, e = parent.ConfirmWindowsStoreV2WithCheckpoint(ctx, leaf, oldImage, s, safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(bundle), ManifestSHA256: expected, Binary: bundle.Binary, Manifest: bundle.ManifestBytes}, resume.Release)
			} else {
				proof, e = parent.ConfirmWindowsStoreV2(ctx, leaf, oldImage)
			}
			if e != nil {
				var prepared *safeio.WindowsPreparedError
				if errors.As(e, &prepared) {
					out.TargetWrites = out.TargetWrites || prepared.Created
					out.Durable = false
					out.RecoveryRequired = out.RecoveryRequired || prepared.Created || prepared.MaybeCreated
					out.RecoveryPath = safeio.PrivateRuntimePreparedPath
				}
				return windowsStoreResult(bundle, "error", out), e
			}
			releaseProofs = append(releaseProofs, proof)
			out.TargetWrites = out.TargetWrites || proof.PreparedCreated()
		}
		if ownedCopy {
			member := StoredRelease{}
			if resuming {
				member = StoredRelease{ID: releaseID(bundle), Version: bundle.Manifest.Version}
			}
			releases, e := readStoreReleases(ctx, s, member)
			if e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			if e := checkImmutableVersion(releases, bundle); e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			found := false
			for _, r := range releases {
				found = found || r.ID == releaseID(bundle)
			}
			if !found && len(releases) >= StoreReleaseLimit {
				return windowsStoreResult(bundle, "error", out), errors.New("native immutable release store capacity reached")
			}
			if e := phase("before-publication"); e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			published, e := ownerHooks.Publish(ctx, controller, safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(bundle), ManifestSHA256: expected, Binary: bundle.Binary, Manifest: bundle.ManifestBytes, ReleaseProofs: releaseProofs})
			prior := out
			out = windowsStoreOutcome(published)
			out.SourceVerified = true
			out.Durable = false
			out.TargetWrites = out.TargetWrites || prior.TargetWrites
			out.Published = out.Published || prior.Published
			out.Committed = out.Committed || prior.Committed
			if e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			if published.ReleaseProof != nil {
				releaseProofs = append(releaseProofs, published.ReleaseProof)
			}
		} else {
			releases, e := readStoreReleases(ctx, s, StoredRelease{})
			if e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			if e = checkImmutableVersion(releases, bundle); e != nil {
				return windowsStoreResult(bundle, "error", out), e
			}
			found := false
			for _, b := range releases {
				found = found || b.ID == releaseID(bundle)
			}
			if !found {
				if len(releases) >= StoreReleaseLimit {
					return windowsStoreResult(bundle, "error", out), errors.New("native immutable release store capacity reached")
				}
				if e = phase("before-publication"); e != nil {
					return windowsStoreResult(bundle, "error", out), e
				}
				published, e := controller.PublishRelease(ctx, safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(bundle), ManifestSHA256: expected, Binary: bundle.Binary, Manifest: bundle.ManifestBytes})
				prior := out
				out = windowsStoreOutcome(published)
				out.SourceVerified = true
				out.Durable = false
				out.TargetWrites = out.TargetWrites || prior.TargetWrites
				out.Published = out.Published || prior.Published
				out.Committed = out.Committed || prior.Committed
				if e != nil {
					return windowsStoreResult(bundle, "error", out), e
				}
				if published.ReleaseProof != nil {
					releaseProofs = append(releaseProofs, published.ReleaseProof)
				}
				if _, e = readStoredRelease(ctx, s, releaseID(bundle)); e != nil {
					return windowsStoreResult(bundle, "error", out), e
				}
				if e = phase("after-publication"); e != nil {
					return windowsStoreResult(bundle, "error", out), e
				}
			}
		}
		if r.Format == ReceiptFormatV3 && installed.ManifestSHA256 == expected {
			out.Published, out.Committed = true, true
			status = "already-installed"
		}
	}
	out.ReleasePublished = true
	pointer, err := storePointer(releaseID(bundle))
	if err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	current, err := EncodeStoreCurrent(pointer)
	if err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	receipt, err := marshalReceiptV3(storeReceiptFor(s.Fingerprint(), StoreActivationWindows))
	if err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	image := safeio.WindowsReleaseStoreImage{ReleaseID: releaseID(bundle), ManifestSHA256: expected, Binary: bundle.Binary, Manifest: bundle.ManifestBytes, Current: current, Receipt: receipt, ReleaseProofs: releaseProofs}
	prior := out
	native, e := controller.Activate(ctx, image, beforeActivate)
	out = windowsStoreOutcome(native)
	out.SourceVerified = true
	out.TargetWrites = out.TargetWrites || prior.TargetWrites
	out.ReleasePublished = out.ReleasePublished || prior.ReleasePublished
	out.Published = out.Published || prior.Published
	out.Committed = out.Committed || prior.Committed
	if e != nil {
		if native.HandoffRequired {
			// Close public seals and release this SAME domain lock before the launcher
			// acquires it to record the private process continuation. No recursion.
			if closeErr := closeController(); closeErr != nil {
				return windowsStoreResult(bundle, "handoff-close-unconfirmed", out), errors.Join(e, closeErr)
			}
			if launchErr := s.StartWindowsReleaseStoreOwnedHandoff(ctx, native.Operation, native.RecordSHA); launchErr != nil {
				status := "handoff-not-started"
				var handoff *safeio.WindowsReleaseStoreHandoffError
				if errors.As(launchErr, &handoff) && handoff.Started {
					status = "handoff-created-unconfirmed"
				}
				out.Phase = status
				return windowsStoreResult(bundle, status, out), errors.Join(e, launchErr)
			}
			out.Phase = "handoff-wait-parent"
			out.Durable = false
			out.RecoveryRequired = true
			return windowsStoreResult(bundle, "handoff-pending", out), storeFailure(out, e)
		}
		return windowsStoreResult(bundle, "error", out), e
	}
	if _, _, err = InspectContext(ctx, final); err != nil {
		out.Durable = false
		out.RecoveryRequired = true
		return windowsStoreResult(bundle, "verification-failed", out), err
	}
	if err = phase("terminal-verified"); err != nil {
		return windowsStoreResult(bundle, "error", out), err
	}
	return windowsStoreResult(bundle, status, out), nil
}

// RunStoreHandoff is reachable only through the exact private app dispatcher.
// The safeio runner validates its actual immutable executable, inherited parent
// handle, private fixed records and all original filesystem identities itself.
func RunStoreHandoff(ctx context.Context, home, opID, recordSHA, parentHandle string, gates ...safeio.WindowsStoreActivationGate) (returned Result, returnedErr error) {
	var out StoreOutcome
	defer func() {
		if returnedErr != nil {
			out.Durable = false
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = returned.StoreOutcome.RecoveryRequired || returned.StoreOutcome.TargetWrites
				out = *returned.StoreOutcome
			}
			returnedErr = storeFailure(out, returnedErr)
		}
	}()
	s, err := safeio.Open(home)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if err := s.Close(); err != nil {
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = true
			}
			returnedErr = errors.Join(returnedErr, err)
		}
	}()
	id, sha, native, err := s.CompleteWindowsReleaseStoreHandoff(ctx, opID, recordSHA, parentHandle, gates...)
	out = windowsStoreOutcome(native)
	if err != nil {
		return Result{Status: "handoff-failed", ReleaseID: id, StoreOutcome: &out, StoreStatePath: StoreStatePath}, storeFailure(out, err)
	}
	bundle, err := readStoredRelease(ctx, s, id)
	if err != nil || bundle.ManifestSHA256 != sha {
		return Result{Status: "handoff-verification-failed", ReleaseID: id, StoreOutcome: &out, StoreStatePath: StoreStatePath}, storeFailure(out, errors.Join(ErrStorePending, err))
	}
	if _, _, err = InspectContext(ctx, home); err != nil {
		out.Durable = false
		out.RecoveryRequired = true
		return windowsStoreResult(bundle, "handoff-verification-failed", out), storeFailure(out, err)
	}
	return windowsStoreResult(bundle, "installed", out), nil
}

// ConfirmWindowsStoreFinal consumes original final file/barrier issuance. It
// creates no native transaction and preserves known publication on failure.
func ConfirmWindowsStoreFinal(ctx context.Context, home string, p safeio.WindowsStoreFinalPublication, record []byte) (returned Result, returnedErr error) {
	var out StoreOutcome
	defer func() {
		if returnedErr != nil {
			out.Durable = false
			out.RecoveryRequired = true
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = true
				out = *returned.StoreOutcome
			}
			returnedErr = storeFailure(out, returnedErr)
		}
	}()
	store, err := safeio.Open(home)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if err := store.Close(); err != nil {
			out.Durable = false
			if returned.StoreOutcome != nil {
				returned.StoreOutcome.Durable = false
				returned.StoreOutcome.RecoveryRequired = true
			}
			returnedErr = errors.Join(returnedErr, err)
		}
	}()
	native, err := store.ConfirmWindowsStoreFinal(ctx, p, record)
	out = windowsStoreOutcome(native)
	if err != nil {
		return Result{Status: "completion-unconfirmed", ReleaseID: p.Transaction.ReleaseID, StoreOutcome: &out, StoreStatePath: StoreStatePath}, err
	}
	bundle, err := readStoredRelease(ctx, store, p.Transaction.ReleaseID)
	if err != nil || bundle.ManifestSHA256 != p.Transaction.ManifestSHA256 {
		return Result{Status: "completion-verification-failed", ReleaseID: p.Transaction.ReleaseID, StoreOutcome: &out, StoreStatePath: StoreStatePath}, errors.Join(ErrStorePending, err)
	}
	if _, _, err := InspectContext(ctx, home); err != nil {
		return windowsStoreResult(bundle, "completion-verification-failed", out), err
	}
	return windowsStoreResult(bundle, "installed", out), nil
}

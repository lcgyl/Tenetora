//go:build windows

package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// A pending control candidate is only a routing hint. Its original owner,
// request, exited writers and before/after anchors are authenticated before
// the machine lease can settle that exact fixed-publication pair.
func recoverWindowsUninstallFixedControl(ctx context.Context, opts UninstallOptions, parent *safeio.Store) (returned error) {
	return recoverWindowsUninstallFixedControlBeforeLease(ctx, opts, parent, nil)
}

func recoverWindowsUninstallFixedControlBeforeLease(ctx context.Context, opts UninstallOptions, parent *safeio.Store, beforeLease func() error) (returned error) {
	name := runtimeUninstallControl(opts.Homes.RuntimeHome)
	observation, err := parent.ObservePendingFixedRouting(ctx, name, strictjson.MaxBytes)
	if err != nil {
		return err
	}
	var candidate runtimeUninstall
	if err := strictjson.Decode(observation.Bytes(), &candidate); err != nil {
		return err
	}
	reference := candidate.Worker
	if candidate.Successor != nil {
		reference = candidate.Successor
	}
	if reference == nil {
		return safeio.ErrFixedPending
	}
	refRaw, err := json.Marshal(reference)
	if err != nil {
		return err
	}
	owner, err := openUninstallOwner(ctx, parent, refRaw)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, owner.close()) }()
	if err := verifyUninstallFixedRequester(ctx, opts, owner, candidate); err != nil {
		return err
	}
	before, after, err := uninstallFixedOriginalPair(observation, owner, name)
	if err != nil {
		return err
	}
	for _, proof := range []safeio.PublicationProof{before, after} {
		_, input, err := parent.SelectPublicationAnchorInput(ctx, proof, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		if err := input.Close(); err != nil {
			return err
		}
	}
	if beforeLease != nil {
		if err := beforeLease(); err != nil {
			return err
		}
	}
	target, err := installcoord.CaptureForRemoval(ctx, opts.Homes.RuntimeHome)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	lease, err := installcoord.OpenExisting(ctx, target, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, lease.Close()) }()
	store := lease.ControlStore()
	if store.Fingerprint() != parent.Fingerprint() {
		return safeio.ErrChanged
	}
	if err := lease.CheckControlPath(ctx, name); err != nil {
		return err
	}
	// Reopen every owner witness through the actual lease, not through the
	// earlier routing observation. No generic unqualified recovery runs here.
	live, err := openUninstallOwner(ctx, store, refRaw)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, live.close()) }()
	if err := verifyUninstallFixedRequester(ctx, opts, live, candidate); err != nil {
		return err
	}
	liveBefore, liveAfter, err := uninstallFixedOriginalPair(observation, live, name)
	if err != nil || liveBefore != before || liveAfter != after {
		return errors.Join(safeio.ErrChanged, err)
	}
	for _, proof := range []safeio.PublicationProof{liveBefore, liveAfter} {
		_, input, err := store.SelectPublicationAnchorInput(ctx, proof, strictjson.MaxBytes)
		if err != nil {
			return err
		}
		if err := input.Close(); err != nil {
			return err
		}
	}
	if _, err := store.RecoverFixedPublication(ctx, before, after); err != nil {
		return err
	}
	if err := store.CheckPublication(ctx, after); err != nil {
		if err := store.CheckPublication(ctx, before); err != nil {
			return err
		}
		if err := store.RestorePreviousPublication(ctx, after, &before); err != nil {
			return err
		}
	}
	if err := store.ConfirmPublicationDurable(ctx, after, strictjson.MaxBytes); err != nil {
		return err
	}
	return live.stream.Check(ctx)
}

func verifyUninstallFixedRequester(ctx context.Context, opts UninstallOptions, owner *uninstallOwner, candidate runtimeUninstall) error {
	if owner == nil || candidate.Home != owner.ref.Home || candidate.Directory != owner.header.Directory {
		return safeio.ErrChanged
	}
	request := owner.header.Request
	if !reflect.DeepEqual(request.Homes, opts.Homes) || request.Project != opts.Project || request.Purge != opts.Purge || request.IncludeHost != opts.IncludeHostIntegrations || request.EnvironmentSHA256 != uninstallEnvironment(opts.Environment) {
		return safeio.ErrChanged
	}
	if err := owner.checkUninstallWritersExited(ctx); err != nil {
		return err
	}
	return safeio.CheckWindowsExecutingImageDigest(ctx, owner.header.Source.SHA256)
}

func uninstallFixedOriginalPair(observation *safeio.PendingFixedRouting, owner *uninstallOwner, name string) (before, after safeio.PublicationProof, returned error) {
	previous := owner.header.Uninstall
	matches := 0
	for _, event := range owner.events {
		if event.Kind != "record-issued" || event.Control == nil || event.Control.Path != name {
			continue
		}
		current := *event.Control
		if current != previous && observation.MatchPublications(previous, current) == nil {
			before, after = previous, current
			matches++
		}
		previous = current
	}
	if matches != 1 {
		return before, after, safeio.ErrFixedConflict
	}
	return before, after, nil
}

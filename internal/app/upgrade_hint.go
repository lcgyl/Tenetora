package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installmachine"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/releasefetch"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/updatehint"
)

type upgradeHintObservation struct {
	release *releasefetch.ReleaseDescriptor
}

// An interrupted ordinary hint publication can fence the runtime's auxiliary
// directory. Recover this exact domain under machine exclusion before a
// mutating entry attempts the complete runtime inventory.
func recoverRuntimeHint(ctx context.Context, homes installregistry.Homes) (recovered bool, returned error) {
	return recoverRuntimeHintWithLease(ctx, homes, nil)
}
func recoverRuntimeHintWithLease(ctx context.Context, homes installregistry.Homes, lease *installcoord.Lease) (recovered bool, returned error) {
	store, err := safeio.Open(homes.RuntimeHome)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	pending, err := updatehint.Pending(ctx, store)
	if err != nil || !pending {
		return false, err
	}
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataPrivateOwned)
	if err != nil {
		return false, err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	apply := func() error {
		if err := installcoord.CheckMaintenance(ctx, homes.RuntimeHome); err != nil {
			return err
		}
		if err := store.CheckDirectoryChain(ctx, []*safeio.MetadataVersion{root}); err != nil {
			return err
		}
		if err := updatehint.Recover(ctx, store); err != nil {
			return fmt.Errorf("update hint recovery requires attention: %w", err)
		}
		return nil
	}
	if lease != nil {
		if err := errors.Join(lease.CheckMaintenance(ctx), lease.Check(ctx)); err != nil {
			return false, err
		}
		return true, apply()
	}
	return true, installmachine.WithMaintenanceLease(ctx, homes, apply)
}

func (o upgradeHintObservation) hint(commit string) updatehint.Release {
	return updatehint.Release{Version: o.release.Version, Commit: commit, SHA256: o.release.ZIPHash}
}

func (o upgradeHintObservation) inputHint(input selectedRuntimeInput) *updatehint.Release {
	if o.release == nil || o.release.Channel != "stable" {
		return nil
	}
	provenance, ok := input.(interface{ Commit() string })
	if !ok {
		return nil
	}
	value := o.hint(provenance.Commit())
	return &value
}

func maintainUpgradeResultHint(ctx context.Context, homes installregistry.Homes, manifest string, release *updatehint.Release) {
	if release == nil {
		return
	}
	current, err := installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
	if err != nil {
		return
	}
	defer current.Close()
	if current.Identity != nil && current.Identity.ManifestSHA256 == manifest {
		maintainUpgradeHint(ctx, homes, current, release)
	}
}

func upgradeHintNetworkFailure(err error) bool {
	var failure *releasefetch.DownloadError
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Code {
	case "transport", "timeout", "incomplete", "http-status":
		return true
	default:
		return false
	}
}

// Hint maintenance follows an authenticated observation and never authorizes
// an upgrade. Its failure cannot replace the primary command's outcome. The
// return value marks a possible state write, including partial publication.
func maintainUpgradeHint(ctx context.Context, homes installregistry.Homes, active installownership.Report, release *updatehint.Release) bool {
	if active.Identity == nil {
		return false
	}
	version, err := releasefetch.ParseNativeVersion(active.Identity.Version)
	if err != nil || version.Channel() != "stable" {
		return false
	}
	if release != nil {
		latest, err := releasefetch.ParseNativeVersion(release.Version)
		if err != nil || latest.Channel() != "stable" || len(release.Commit) != 40 || release.Commit == "unknown" {
			return false
		}
	}
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctx = work
	_ = installmachine.WithStandaloneLease(ctx, homes, nil, func() (returned error) {
		current, err := installownership.Revalidate(ctx, installownership.Options{Home: homes.RuntimeHome}, active.Snapshot)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, current.Close()) }()
		store, err := safeio.Open(homes.RuntimeHome)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, store.Close()) }()
		if release == nil {
			_, err = updatehint.Failure(ctx, store, active.Identity.Version, time.Now().UTC())
		} else {
			_, err = updatehint.Success(ctx, store, active.Identity.Version, *release, time.Now().UTC())
		}
		return err
	})
	return true
}

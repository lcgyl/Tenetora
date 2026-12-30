package installcoord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const (
	ReleaseCleanupPath   = "state/go-v1/release-cleanup.json"
	ReleaseCleanupFormat = "tenetora-go-release-cleanup-v1"
	LegacyUninstallPath  = "state/go-v1/uninstall-runtime.json"
	UninstallFormat      = "tenetora-go-runtime-uninstall-v1"
	PurgeFormat          = "tenetora-go-runtime-purge-v1"
	PurgeJournalLimit    = 16 * 1024 * 1024
)

var ErrPendingMaintenance = errors.New("runtime maintenance is pending")

// Preserve the common pending category while identifying the exact verified
// cleanup envelope. Other maintenance kinds do not acquire this marker.
var ErrPendingReleaseCleanup = fmt.Errorf("%w: release cleanup", ErrPendingMaintenance)

func maintenanceHomeDigest(home string) string {
	sum := sha256.Sum256([]byte(home))
	return hex.EncodeToString(sum[:])
}

func RuntimeUninstallControl(home string) string {
	return ".tenetora-runtime-uninstall-" + maintenanceHomeDigest(home)[:32] + ".json"
}

func RuntimePurgeControl(home string) string {
	return ".tenetora-runtime-purge-" + maintenanceHomeDigest(home)[:32] + ".json"
}

// CheckMaintenance observes the maintenance records without writing any state.
// Writers must also perform the check under their retained machine lease.
func CheckMaintenance(ctx context.Context, home string) (returned error) {
	target, err := Capture(ctx, home)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, target.Close()) }()
	facts, err := target.Facts()
	if err != nil {
		return err
	}
	parent, err := safeio.OpenInput(filepath.Dir(facts.Path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	return checkMaintenance(ctx, parent, facts.Path)
}

// CheckMaintenance allows other runtime writers to proceed after maintenance
// has settled. Maintenance itself validates each record before resuming it.
func (l *Lease) CheckMaintenance(ctx context.Context) error {
	if err := l.Check(ctx); err != nil {
		return err
	}
	return checkMaintenance(ctx, l.ControlStore(), l.state.runtimePath)
}

func checkMaintenance(ctx context.Context, parent *safeio.Store, home string) (returned error) {
	if err := checkMaintenanceRecord(ctx, parent, RuntimePurgeControl(home), PurgeFormat, home, "purge", PurgeJournalLimit); err != nil {
		return err
	}
	if err := checkMaintenanceRecord(ctx, parent, RuntimeUninstallControl(home), UninstallFormat, home, "uninstall", strictjson.MaxBytes); err != nil {
		return err
	}
	store, err := safeio.OpenInput(home)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	if err := checkMaintenanceRecord(ctx, store, LegacyUninstallPath, UninstallFormat, home, "uninstall", strictjson.MaxBytes); err != nil {
		return err
	}
	return checkMaintenanceRecord(ctx, store, ReleaseCleanupPath, ReleaseCleanupFormat, home, "release cleanup", strictjson.MaxBytes)
}

func checkMaintenanceRecord(ctx context.Context, store *safeio.Store, path, format, home, operation string, limit int) (returned error) {
	digest := maintenanceHomeDigest(home)
	raw, selected, err := store.SelectInput(ctx, path, int64(limit), safeio.InputPrivateState)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrFixedPending) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not verify %s state: %w", operation, err)
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	// Only the envelope decides exclusion. The owning maintenance command
	// validates the full journal before interpreting any removal authority.
	var fields map[string]json.RawMessage
	var actualFormat, actualHome string
	if err := strictjson.DecodeBounded(raw, &fields, limit); err != nil ||
		json.Unmarshal(fields["format"], &actualFormat) != nil || actualFormat != format ||
		json.Unmarshal(fields["home_sha256"], &actualHome) != nil || actualHome != digest {
		return errors.New("invalid runtime maintenance record")
	}
	if err := selected.Check(ctx, store, path); err != nil {
		return err
	}
	switch string(fields["settled"]) {
	case "true":
		if rawOrigin, ok := fields["parent_origin"]; ok && string(rawOrigin) != "null" {
			if format != UninstallFormat {
				return errors.New("unexpected parent origin completion record")
			}
			var origin ParentOriginRetirement
			var directory string
			if err := strictjson.Decode(rawOrigin, &origin); err != nil {
				return err
			}
			if json.Unmarshal(fields["directory_id"], &directory) != nil || !origin.Retired {
				return errors.New("parent origin retirement is incomplete")
			}
			parent, err := safeio.OpenInput(filepath.Dir(home))
			if err != nil {
				return err
			}
			err = errors.Join(origin.Validate(parent, home, directory), parent.Close())
			if err != nil {
				return err
			}
		}
		return nil
	case "false":
		pending := ErrPendingMaintenance
		if format == ReleaseCleanupFormat && path == ReleaseCleanupPath {
			pending = ErrPendingReleaseCleanup
		}
		return fmt.Errorf("%w: finish the original %s before changing the runtime", pending, operation)
	default:
		return errors.New("invalid runtime maintenance completion state")
	}
}

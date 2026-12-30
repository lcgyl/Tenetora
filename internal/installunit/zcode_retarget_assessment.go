package installunit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
)

// AssessZCodeRetargetSource tells an existing-only plan whether the requested
// new SDK storage can be a move of a previously owned global ZCode unit. It
// observes the same immutable old locator, controller, receipt and native-root
// identities used by Execute, without preparing the new target, acquiring a
// lock, invoking the SDK or publishing a transfer. True only includes a plan
// unit: it means an authenticated prior source is available, not that every
// public resource is healthy or eligible for removal. The writer must
// independently revalidate every input and its actual Before under real locks.
func AssessZCodeRetargetSource(ctx context.Context, options Options) (eligible bool, returned error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !zcodeGlobal(options.Tool, options.Scope) {
		return false, nil
	}
	if !slices.Contains([]string{"copy", "auto", "symlink"}, options.Mode) {
		return false, ErrUnsupported
	}
	// Original global ZCode native installation always copies its package.
	// This value copy affects observation only; the caller retains its raw
	// requested mode for the planner/writer's actual feedback contract.
	options.Mode = "copy"
	if err := zcodeContract(); err != nil {
		return false, err
	}
	homes, err := installregistry.ResolveHomes(installregistry.Config{UserHome: options.Homes.UserHome, OSUserHome: options.Homes.OSUserHome, RuntimeHome: options.Homes.RuntimeHome, RegistryHome: options.Homes.RegistryHome})
	if err != nil {
		return false, err
	}
	options.Homes = homes
	options.Root, err = installregistry.NormalizePath(options.Root, homes.UserHome)
	if err != nil {
		return false, err
	}
	options.TargetRoot, err = selectedTarget(options)
	if err != nil {
		return false, err
	}
	if options.TargetRoot == homes.RuntimeHome || inside(homes.RuntimeHome, options.TargetRoot) || options.TargetRoot == filepath.Dir(options.TargetRoot) {
		return false, ErrConflict
	}
	if _, err := os.Lstat(homes.RuntimeHome); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	source, err := installownership.Inspect(ctx, installownership.Options{Home: homes.RuntimeHome})
	if err != nil {
		return false, err
	}
	defer func() {
		returned = errors.Join(returned, source.Close())
		if returned != nil {
			eligible = false
		}
	}()
	if !source.RuntimeResourcesVerified || source.Identity == nil || !source.Identity.CurrentPlatform || !source.SnapshotAvailable {
		return false, ErrConflict
	}
	policy, err := selectZcodePolicy(ctx, options)
	if err != nil {
		return false, err
	}
	defer policy.close()
	probe := &selected{options: options, zcode: policy}
	return probe.zcodeCanPrepareMissingTarget(ctx)
}

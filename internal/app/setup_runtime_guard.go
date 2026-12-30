package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// setupNativeRuntime joins the machine exclusion domain even if a fresh
// installation has reserved a name that has not been published yet.
func setupNativeRuntime(ctx context.Context, source, runtimeHome, manifest string) (result nativeinstall.Result, returned error) {
	absolute, err := filepath.Abs(runtimeHome)
	if err != nil {
		return result, err
	}
	if _, err := nativeinstall.Verify(source, manifest); err != nil {
		return result, err
	}
	result, returned = installRuntimeSetup(ctx, source, absolute, manifest, os.Getenv("TENETORA_BOOTSTRAP_KEEP_CURRENT") == "1")
	if diagnostics, ok := ctx.Value(runtimeSetupLogKey{}).(*installBootstrapLog); ok && result.Launcher != "" {
		diagnostics.runtimeHome = absolute
		diagnostics.attempted = true
		diagnostics.settled = returned == nil
	}
	return result, returned
}

// The previous installer used a temporary advisory lock per lexical home.
// Occupancy is a diagnostic only. It conveys no ownership, clearance to
// replace legacy resources, or permission to inherit a Python lock.
func legacyInstallBusy(ctx context.Context, absolute string) bool {
	temp, err := safeio.OpenInput(os.TempDir())
	if err != nil {
		return false
	}
	defer temp.Close()
	homes := []string{absolute}
	if canonical, err := filepath.EvalSymlinks(absolute); err == nil && canonical != absolute {
		homes = append(homes, canonical)
	}
	for _, home := range homes {
		name := fmt.Sprintf("tenetora-install-%x.lock", sha256.Sum256([]byte(home)))
		if busy, err := temp.ObserveExistingLock(ctx, name); err == nil && busy {
			return true
		}
	}
	return false
}

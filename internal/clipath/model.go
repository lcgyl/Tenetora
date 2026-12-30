// Package clipath manages only the stable launcher PATH entry. Runtime and host
// installation remain separate surfaces; a PATH result never grants host trust.
package clipath

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const StartMarker = "# >>> tenetora managed PATH >>>"
const EndMarker = "# <<< tenetora managed PATH <<<"
const Format = "tenetora-cli-path-v1"
const stateBase = "state/go-v1/cli-path"
const maxProfileBytes = 1024 * 1024

var ErrConflict = errors.New("PATH inputs conflict; existing user data preserved")
var ErrRecovery = errors.New("PATH operation requires retained recovery")
var ErrUnsupported = errors.New("PATH management is not implemented on this platform")

type Options struct {
	Home     string
	UserHome string
	Shell    string
	DryRun   bool
	// DisplayHome preserves the caller's lexical spelling for user-facing
	// shell profile content. Ownership and transaction checks use Home.
	DisplayHome string `json:"-"`
	// Checkpoint is a caller-owned test/coordination seam, never CLI input.
	Checkpoint    func(context.Context, string) error `json:"-"`
	namespace     string                              `json:"-"`
	machineBefore *MachineBefore
}

type MachineBefore struct {
	OperationID string `json:"operation_id"`
	Home        string `json:"home"`
	HomeID      string `json:"home_id"`
	UserHome    string `json:"user_home"`
	UserID      string `json:"user_id"`
	Profile     string `json:"profile"`
	Shell       string `json:"shell"`
	NativeID    string `json:"native_id,omitempty"`
	Mode        uint32 `json:"mode"`
	BeforeSHA   string `json:"before_sha256"`
	AfterSHA    string `json:"after_sha256"`
}

type MachineProjection struct {
	Before      MachineBefore            `json:"before"`
	Publication *safeio.PublicationProof `json:"publication,omitempty"`
}

type ProfileRetirement struct {
	Profile string `json:"profile,omitempty"`
	Status  string `json:"status"`
}

// RetireProfiles removes exact managed POSIX PATH blocks for a verified home.
// Mutating callers must hold the corresponding runtime's machine lease.
func RetireProfiles(ctx context.Context, o Options) ([]ProfileRetirement, error) {
	return retireProfilesPlatform(ctx, o)
}

// RecoverFlatProfileRetirements settles only exact recorded profile
// publications that prevent inspection of the runtime's parent directory.
// The caller holds the existing runtime machine lease.
func RecoverFlatProfileRetirements(ctx context.Context, o Options) ([]ProfileRetirement, error) {
	return recoverFlatProfileRetirementsPlatform(ctx, o)
}

type Result struct {
	Format           string `json:"format"`
	Status           string `json:"status"`
	Home             string `json:"home"`
	Profile          string `json:"profile"`
	Shell            string `json:"shell"`
	Command          string `json:"command"`
	Changed          bool   `json:"changed"`
	Published        bool   `json:"published"`
	Durable          bool   `json:"durable"`
	RecoveryRequired bool   `json:"recovery_required"`
	DryRun           bool   `json:"dry_run"`
	OperationID      string `json:"operation_id,omitempty"`
	// A child CLI cannot invalidate or refresh its parent's shell command cache.
	ParentShellReloadRequired   bool   `json:"parent_shell_reload_required"`
	AuthorizationEligible       bool   `json:"authorization_eligible"`
	WindowsEnvironmentBroadcast string `json:"windows_environment_broadcast,omitempty"`
}

func checkpoint(ctx context.Context, o Options, phase string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.Checkpoint != nil {
		return o.Checkpoint(ctx, phase)
	}
	return nil
}

func Configure(ctx context.Context, o Options) (Result, error) { return configurePlatform(ctx, o) }

// Restore settles only this home/profile's recorded operation and restores its
// own exact output. A later user replacement, even same-byte, is preserved.
func Restore(ctx context.Context, o Options, id string) (Result, error) {
	return restorePlatform(ctx, o, id)
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func encode(v any) []byte    { b, _ := json.Marshal(v); return append(b, '\n') }

func finishResult(result *Result, returned *error, cleanup error) {
	if cleanup == nil {
		return
	}
	*returned = errors.Join(*returned, cleanup)
	if result.Published || result.OperationID != "" {
		result.Status = "RECOVERY_REQUIRED"
		result.RecoveryRequired = true
	} else {
		result.Status = "BLOCKED"
	}
}

func finishOperation(result *Result, returned *error) {
	if *returned != nil && result.OperationID != "" && result.Status != "BLOCKED" {
		result.Status = "RECOVERY_REQUIRED"
		result.RecoveryRequired = true
	}
}

// Package installmachine coordinates explicit installation requests. A plan is
// an observation; only retained producer participants can authorize mutations.
package installmachine

import (
	"context"
	"time"

	"github.com/lcgyl/tenetora/internal/clipath"
	"github.com/lcgyl/tenetora/internal/githooks"
	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installplan"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
)

const Format = "tenetora-go-install-machine-v1"

// Request is in-process input. Environment values and verification handles are
// deliberately not serializable as transaction authority or public feedback.
type Request struct {
	Options    installplan.Options                 `json:"-"`
	Now        time.Time                           `json:"-"`
	Checkpoint func(context.Context, string) error `json:"-"`
	// A bootstrap for an already installed runtime may bind the request to
	// the exact manifest it verified. This never authorizes activation.
	ExpectedRuntimeManifest string `json:"-"`
	// Package-private deterministic deadline fault seam; application callers use the fixed bounded default.
	recoveryTimeout time.Duration
	skipRecovery    bool
	upgrade         *upgradeOperation
}

// UnitOutcome contains public execution facts only. Private Before snapshots
// and shared SDK documents belong in the private machine journal.
type UnitOutcome struct {
	Key                      string                         `json:"key"`
	Kind                     string                         `json:"kind"`
	Project                  string                         `json:"project_path"`
	Status                   string                         `json:"status"`
	ReturnCode               int                            `json:"returncode"`
	Changed                  bool                           `json:"changed"`
	ValidatedKeep            bool                           `json:"validated_keep,omitempty"`
	GovernanceStatus         string                         `json:"governance_status,omitempty"`
	TargetPreparation        *installcoord.PreparationFacts `json:"target_preparation,omitempty"`
	UnitPreparation          string                         `json:"unit_preparation,omitempty"`
	FreshDurabilityConfirmed bool                           `json:"fresh_durability_confirmed"`
	Compensated              bool                           `json:"compensated"`
	CompensationCommitted    bool                           `json:"compensation_committed"`
	CompensationDurable      bool                           `json:"compensation_durable"`
	PriorCommitObserved      bool                           `json:"prior_commit_observed"`
	RecoveryRequired         bool                           `json:"recovery_required"`
	Result                   installunit.Result             `json:"result"`
	Error                    string                         `json:"error,omitempty"`
}

type Compensation struct {
	Attempted        bool   `json:"attempted"`
	Committed        bool   `json:"committed"`
	Durable          bool   `json:"durable"`
	RecoveryRequired bool   `json:"recovery_required"`
	Error            string `json:"error,omitempty"`
}

type Result struct {
	Format             string                                `json:"format"`
	Action             string                                `json:"action"`
	Status             string                                `json:"result"`
	ReadOnly           bool                                  `json:"read_only"`
	OperationID        string                                `json:"operation_id,omitempty"`
	SurfaceCount       int                                   `json:"surface_count"`
	GovernanceCount    int                                   `json:"governance_count"`
	ProjectCount       int                                   `json:"project_count"`
	ChangedUnits       int                                   `json:"changed_units"`
	Units              []UnitOutcome                         `json:"units"`
	GitExcludes        []GitExcludeOutcome                   `json:"git_excludes,omitempty"`
	Activation         *nativeinstall.Result                 `json:"activation,omitempty"`
	LegacyBackup       string                                `json:"legacy_backup,omitempty"`
	ActivationDeferred bool                                  `json:"activation_deferred,omitempty"`
	PATH               *clipath.Result                       `json:"path,omitempty"`
	Hooks              *githooks.MachineHookResult           `json:"hooks,omitempty"`
	ProjectHooks       []UpgradeHookOutcome                  `json:"project_hooks,omitempty"`
	CodexRepair        *CodexRepairResult                    `json:"codex_repair,omitempty"`
	Decision           string                                `json:"decision,omitempty"`
	Registry           *installregistry.MachineRegistryFacts `json:"registry,omitempty"`
	Committed          bool                                  `json:"committed"`
	Durable            bool                                  `json:"durable"`
	RecoveryRequired   bool                                  `json:"recovery_required"`
	RecoveryPath       string                                `json:"recovery_path,omitempty"`
	Compensation       Compensation                          `json:"compensation"`
	Error              string                                `json:"error,omitempty"`
	Limitations        []string                              `json:"limitations,omitempty"`
	StaleProjects      []string                              `json:"stale_projects,omitempty"`
	RecoveredOperation *RecoveredOperation                   `json:"recovered_operation,omitempty"`
}

// RecoveredOperation describes the previous operation settled before the
// current request was freshly evaluated. Its success never substitutes for
// installation verification of the current request.
type RecoveredOperation struct {
	OperationID         string `json:"operation_id"`
	Decision            string `json:"decision"`
	Committed           bool   `json:"committed"`
	Durable             bool   `json:"durable"`
	ContainersPreserved bool   `json:"containers_preserved"`
}

// Package installunit applies one explicitly requested tool/scope resource
// unit. Read-only installation plans never invoke this writer on their own.
package installunit

import (
	"context"
	"errors"
	"time"

	"github.com/lcgyl/tenetora/internal/installcoord"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const Format = "tenetora-go-install-unit-v1"
const receiptFormat = "tenetora-go-install-unit-receipt-v1"
const operationFormat = "tenetora-go-install-unit-operation-v1"
const terminalFormat = "tenetora-go-install-unit-terminal-v1"
const stateDirectory = "state/go-v1/install-units"

// Native43 plus retained project descriptors and conditional removal proofs
// need a bounded journal envelope larger than the original skills-only unit.
// Filesystem-root canonical paths repeat in those individually named proofs.
const maxMetadataBytes = 1024 * 1024
const maxFileBytes = 512 * 1024
const maxTransactions = 64

var ErrConflict = errors.New("installation unit inputs conflict; existing resources preserved")
var ErrRecovery = errors.New("installation unit requires conditional recovery; all versions preserved")
var ErrUnsupported = errors.New("installation unit tool, mode or native platform is not implemented")

type Options struct {
	// MachineSourceReport is borrowed from the machine coordinator during
	// recovery. MachineSourceCheck remains the authoritative fence and is
	// invalidated by the coordinator before final recovery publication.
	MachineSourceReport   *installownership.Report
	MachineSourceCheck    func(context.Context) error
	codexAdoptionWitness  *codexProfileAdoption
	CodexProjectCompanion bool
	CodexSharedProject    bool
	CodexHookRetirement   bool
	CodexLegacyRepair     bool
	machineMembership     *machineMembershipBinding
	machineAuxiliary      []*installcoord.Target
	machineAuxPrepared    map[*installcoord.Target]*installcoord.PreparedTarget
	MachineUpgrade        *MachineUpgradeSource
	MachineDSHLoose       bool
	codexOldProfile       *codexOldProfile
	observeRetiredRuntime bool
	codexDescriptorRoot   string // Existing descriptor selected when all project fallbacks are off.
	RuntimeRole           RuntimeRole
	RuntimeOwnerScope     string
	Root                  string
	Homes                 installregistry.Homes
	Tool                  string
	Scope                 string
	TargetRoot            string
	Mode                  string
	Force                 bool
	RequireFull           bool
	AllowSkillsOnly       bool
	// CodexHooks keeps the original explicit auto/native/project/off policy.
	// An empty value means auto; it never grants trust or ownership.
	codexProjectLayout     *codexProjectLayout
	codexProjectMode       string // Request-local routing hint; the retained controller/intent still authenticate every write.
	PruneShadowed          bool
	MachineRoleDemotion    bool
	AllowTrackedCodexHooks bool
	CodexHooks             string
	Action                 string
	Environment            map[string]string
	Now                    time.Time
	// Checkpoint is a bounded task/installer fault-injection seam. It cannot
	// authorize ownership or override a filesystem/source fence.
	Checkpoint func(context.Context, string) error
}

type Result struct {
	Format                      string           `json:"format"`
	Action                      string           `json:"action"`
	Status                      string           `json:"status"`
	RuntimeRole                 RuntimeRole      `json:"runtime_role,omitempty"`
	RuntimeOwnerScope           string           `json:"runtime_owner_scope,omitempty"`
	HookMode                    string           `json:"hook_mode,omitempty"`
	Capability                  string           `json:"capability"`
	Tool                        string           `json:"tool"`
	Scope                       string           `json:"scope"`
	Mode                        string           `json:"mode"`
	RequestedMode               string           `json:"requested_mode"`
	Root                        string           `json:"project_path"`
	TargetRoot                  string           `json:"target_root"`
	Version                     string           `json:"version"`
	ResourceCount               int              `json:"resource_count"`
	RuntimeActivation           string           `json:"runtime_activation"`
	HostAssociation             string           `json:"host_association"`
	Installed                   int              `json:"installed"`
	Updated                     int              `json:"updated"`
	Current                     int              `json:"current"`
	OperationCommitted          bool             `json:"operation_committed"`
	Durable                     bool             `json:"durable"`
	RecoveryRequired            bool             `json:"recovery_required"`
	RecoveryStatus              string           `json:"recovery_status,omitempty"`
	Recovery                    *RecoveryOutcome `json:"recovery,omitempty"`
	TransactionID               string           `json:"transaction_id,omitempty"`
	Postflight                  string           `json:"postflight"`
	Error                       string           `json:"error,omitempty"`
	ContainersPreserved         bool             `json:"containers_preserved"`
	AuthorizationEligible       bool             `json:"authorization_eligible"`
	ProjectGitExclude           string           `json:"project_git_exclude,omitempty"`
	PluginState                 string           `json:"plugin_state,omitempty"`
	RegistrationState           string           `json:"registration_state,omitempty"`
	OfficialMarketplaceRepaired bool             `json:"official_marketplace_repaired,omitempty"`
	ActivationState             string           `json:"activation_state,omitempty"`
	DeclaredHookCount           int              `json:"declared_hook_count,omitempty"`
	SupportedHookCount          int              `json:"supported_hook_count,omitempty"`
	UnsupportedHookEvents       []string         `json:"unsupported_hook_events,omitempty"`
}

// RecoveryOutcome describes one authenticated prior unit transaction observed
// or settled by this request. It cannot authorize a later desired transaction.
type RecoveryOutcome struct {
	// Bound machine recovery records any actual file barrier, independently
	// from the complete current/terminal domain durability confirmation.
	FreshDurabilityConfirmed bool   `json:"fresh_durability_confirmed,omitempty"`
	TransactionID            string `json:"transaction_id"`
	Status                   string `json:"status"`
	Committed                bool   `json:"committed"`
	Durable                  bool   `json:"durable"`
}

type resource struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Mode    uint32 `json:"mode"`
	Content []byte `json:"-"`
}

type sourceIdentity struct {
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	SourceSHA256   string `json:"source_sha256"`
	BinarySHA256   string `json:"binary_sha256"`
}

type binding struct {
	UnitID        string `json:"unit_id"`
	HomeSHA256    string `json:"home_sha256"`
	HomeID        string `json:"home_id"`
	StoreSHA256   string `json:"store_sha256"`
	StoreID       string `json:"store_id"`
	Target        string `json:"target"`
	TargetID      string `json:"target_id"`
	ProjectSHA256 string `json:"project_sha256"`
	Tool          string `json:"tool"`
	Scope         string `json:"scope"`
}

type receipt struct {
	MachineRestore   *machineRestore           `json:"machine_restore,omitempty"`
	Format           string                    `json:"format"`
	Binding          binding                   `json:"binding"`
	Revision         uint64                    `json:"revision"`
	TransactionID    string                    `json:"transaction_id"`
	Source           sourceIdentity            `json:"source"`
	Resources        []safeio.PublicationProof `json:"resources"`
	Runtime          *runtimeRoleRecord        `json:"runtime_role,omitempty"`
	CursorRetirement *safeio.PublicationProof  `json:"cursor_retirement,omitempty"`
	Claude           *claudeSpec               `json:"claude,omitempty"`
	CodexProjects    []codexProjectSpec        `json:"codex_projects,omitempty"`
	CodexProject     *codexProjectSpec         `json:"codex_project,omitempty"`
	Codex            *codexSpec                `json:"codex,omitempty"`
	Lifecycle        *lifecycleModes           `json:"lifecycle_modes,omitempty"`
	Links            []safeio.SymlinkProof     `json:"directory_links,omitempty"`
	DSH              *dshSpec                  `json:"dsh,omitempty"`
	ZCode            *zcodeSpec                `json:"zcode,omitempty"`
}

type directory struct {
	Path             string `json:"path"`
	NativeID         string `json:"native_id"`
	Created          bool   `json:"created"`
	CreationUnproven bool   `json:"creation_unproven"`
	ParentID         string `json:"parent_id"`
}

type entry struct {
	Path       string                   `json:"path"`
	Previous   *safeio.PublicationProof `json:"previous,omitempty"`
	Current    *safeio.PublicationProof `json:"current,omitempty"`
	Removal    *safeio.RemovalProof     `json:"removal,omitempty"`
	Retirement *safeio.RemovalProof     `json:"retirement,omitempty"`
}

type operation struct {
	removalObserved    bool
	Format             string                `json:"format"`
	Binding            binding               `json:"binding"`
	ID                 string                `json:"id"`
	Revision           uint64                `json:"revision"`
	Status             string                `json:"status"`
	Source             sourceIdentity        `json:"source"`
	PreviousReceipt    []byte                `json:"previous_receipt,omitempty"`
	Proposal           receipt               `json:"proposal"`
	IntentSHA256       string                `json:"intent_sha256"`
	Directories        []directory           `json:"directories"`
	ModeChanges        []lifecycleModeChange `json:"mode_changes,omitempty"`
	LinkEntries        []lifecycleLinkEntry  `json:"link_entries,omitempty"`
	Entries            []entry               `json:"entries"`
	ReceiptPublication safeio.FixedOutcome   `json:"receipt_publication"`
	wire               *wire
}

type intent struct {
	MachineMembership     *MachineMembership    `json:"machine_membership,omitempty"`
	MachineRestore        *machineRestore       `json:"machine_restore,omitempty"`
	Format                string                `json:"format"`
	Binding               binding               `json:"binding"`
	ID                    string                `json:"id"`
	Revision              uint64                `json:"revision"`
	Source                sourceIdentity        `json:"source"`
	PreviousReceiptSHA256 string                `json:"previous_receipt_sha256"`
	Resources             []resource            `json:"resources"`
	Runtime               *runtimeRoleRecord    `json:"runtime_role,omitempty"`
	Cursor                *cursorIntent         `json:"cursor,omitempty"`
	Claude                *claudeIntent         `json:"claude,omitempty"`
	CodexAdoption         *codexAdoptionSpec    `json:"codex_adoption,omitempty"`
	CodexProject          *codexProjectIntent   `json:"codex_project,omitempty"`
	Codex                 *codexIntent          `json:"codex,omitempty"`
	ModeChanges           []lifecycleModeChange `json:"mode_changes,omitempty"`
	Lifecycle             *lifecycleModes       `json:"lifecycle_modes,omitempty"`
	DSH                   *dshIntent            `json:"dsh,omitempty"`
	ZCode                 *zcodeIntent          `json:"zcode,omitempty"`
}

// cursorIntent is sealed by the existing immutable intent/terminal chain.
// ManagedJSON authenticates only the native projection, never the whole user
// document. Before retains the actual input selected for this transaction.
type cursorIntent struct {
	ManagedJSON     []byte                   `json:"managed_json"`
	RetiredDocument *resource                `json:"retired_document,omitempty"`
	Before          *safeio.PublicationProof `json:"before,omitempty"`
}

type terminal struct {
	Format        string  `json:"format"`
	Binding       binding `json:"binding"`
	ID            string  `json:"id"`
	Revision      uint64  `json:"revision"`
	Status        string  `json:"status"`
	IntentSHA256  string  `json:"intent_sha256"`
	ReceiptSHA256 string  `json:"receipt_sha256"`
}

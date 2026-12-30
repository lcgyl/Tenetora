// Package environmentstatus collects explicit local facts without installing,
// trusting or activating resources. Its queries do not create project state.
package environmentstatus

import (
	"context"
	"time"

	"github.com/lcgyl/tenetora/internal/control"
	"github.com/lcgyl/tenetora/internal/findingack"
	"github.com/lcgyl/tenetora/internal/hookmetrics"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/project"
)

const Schema = "tenetora-go-environment-status-v1"

type Finding = findingack.Finding
type Remediation = findingack.Remediation

type SourceBinding struct {
	Platform    string `json:"platform"`
	Scope       string `json:"scope"`
	Kind        string `json:"kind"`
	Version     string `json:"version"`
	Fingerprint string `json:"fingerprint"`
	Present     bool   `json:"present"`
	Canonical   bool   `json:"canonical"`
	Trusted     bool   `json:"trusted"`
	Locator     string `json:"-"`
}
type Observation struct {
	Status            string `json:"status"`
	Version           string `json:"version"`
	SourceFingerprint string `json:"source_fingerprint"`
	ObservedAt        string `json:"observed_at"`
	CurrentSession    bool   `json:"current_session"`
	DispatchStatus    string `json:"dispatch_status"`
	SourceKind        string `json:"source_kind,omitempty"`
	ExecutionBinding  string `json:"execution_binding,omitempty"`
	PluginAssociation string `json:"plugin_association,omitempty"`
}
type Options struct {
	DSHLooseSkills         bool // Observe the selected independent loose surface.
	sdkProcesses           *sdkQueryProcesses
	codexMetadataOverrides []string
	Root                   string
	Homes                  installregistry.Homes
	Tools                  []string
	Scope                  string
	Now                    time.Time
	Environment            map[string]string
	Identity               control.Identity
	ReadObservation        func(context.Context, SourceBinding) (Observation, error)
}
type SkillInstall struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	State       string `json:"state"`
	Mode        string `json:"mode"`
	Version     string `json:"version"`
	Fingerprint string `json:"fingerprint"`
}
type DelegationCapabilities struct {
	PlatformSupport   string   `json:"platform_support"`
	SupportBasis      string   `json:"support_basis"`
	DispatchLabel     string   `json:"dispatch_label"`
	Modes             []string `json:"modes"`
	IsolationContract string   `json:"isolation_contract"`
	Observed          bool     `json:"observed"`
}
type ToolInstall struct {
	Tool               string                 `json:"tool"`
	Scope              string                 `json:"scope"`
	InstallRoot        string                 `json:"install_root"`
	Path               string                 `json:"path"`
	State              string                 `json:"state"`
	Mode               string                 `json:"mode"`
	Command            string                 `json:"command"`
	CommandAvailable   bool                   `json:"command_available"`
	Skills             []SkillInstall         `json:"skills"`
	PluginState        string                 `json:"plugin_state"`
	HooksState         string                 `json:"hooks_state"`
	ActivationState    string                 `json:"activation_state"`
	RegistrationState  string                 `json:"registration_state"`
	RuntimeState       string                 `json:"runtime_state"`
	HookMode           string                 `json:"hook_mode"`
	DegradedReason     string                 `json:"degraded_reason"`
	Source             SourceBinding          `json:"effective_source"`
	Observation        Observation            `json:"runtime_observation"`
	Delegation         DelegationCapabilities `json:"delegation_capabilities"`
	Relevant           bool                   `json:"relevant"`
	MaximumCapability  string                 `json:"maximum_capability"`
	PackageFingerprint string                 `json:"package_fingerprint"`
	VersionAlignment   VersionAlignment       `json:"version_alignment"`
}
type VersionAlignment struct {
	Status   string `json:"status"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
	Basis    string `json:"basis"`
}
type Health struct {
	Status               string   `json:"status"`
	Summary              string   `json:"summary"`
	RelevantPlatforms    []string `json:"relevant_platforms"`
	ActivePlatforms      []string `json:"active_platforms"`
	ActionableFindings   int      `json:"actionable_findings"`
	DormantFindings      int      `json:"dormant_findings"`
	AcknowledgedFindings int      `json:"acknowledged_findings"`
	NextActions          []string `json:"next_actions"`
}
type Upgrade struct {
	Status        string `json:"status"`
	Stage         string `json:"stage"`
	TargetVersion string `json:"target_version"`
	Recoverable   bool   `json:"recoverable"`
	Legacy        bool   `json:"legacy"`
}
type Runtime struct {
	Status           string                          `json:"status"`
	Version          string                          `json:"version"`
	ManifestSHA256   string                          `json:"manifest_sha256"`
	SourceSHA256     string                          `json:"source_sha256"`
	HostIntegrations string                          `json:"host_integrations"`
	Store            *nativeinstall.StoreObservation `json:"store,omitempty"`
}
type Snapshot struct {
	Status   string         `json:"status"`
	Counts   map[string]int `json:"counts"`
	Recent   []Activity     `json:"recent"`
	Problems []string       `json:"problems"`
}
type CommitHookFile struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Managed    bool   `json:"managed"`
	Executable bool   `json:"executable"`
}
type CommitHookSnapshot struct {
	Snapshot
	Directory      string           `json:"hooks_directory,omitempty"`
	Scope          string           `json:"scope,omitempty"`
	Shared         bool             `json:"shared,omitempty"`
	Decision       string           `json:"decision"`
	DecisionSource string           `json:"decision_source"`
	Hooks          []CommitHookFile `json:"hooks"`
}
type Activity struct {
	Type      string `json:"type"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	Timestamp string `json:"timestamp"`
}
type AcknowledgementState struct {
	Status   string `json:"status"`
	Stored   int    `json:"stored"`
	Active   int    `json:"active"`
	Applied  int    `json:"applied"`
	Expired  int    `json:"expired"`
	Revision uint64 `json:"revision"`
}
type AcknowledgementAction struct {
	Action             string `json:"action"`
	Status             string `json:"status"`
	FindingID          string `json:"finding_id"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	OperationCommitted bool   `json:"operation_committed"`
}
type Report struct {
	project.Status
	Schema                string                 `json:"schema"`
	QueryStatus           string                 `json:"query_status"`
	Root                  string                 `json:"root"`
	Scope                 string                 `json:"scope"`
	ToolSelection         string                 `json:"tool_selection"`
	ObservedAt            string                 `json:"observed_at"`
	Tools                 []ToolInstall          `json:"tools"`
	Findings              []Finding              `json:"findings"`
	Health                Health                 `json:"health"`
	Runtime               Runtime                `json:"runtime"`
	Upgrade               Upgrade                `json:"upgrade"`
	Activity              Snapshot               `json:"activity"`
	Alignment             Snapshot               `json:"alignment"`
	Delegation            Snapshot               `json:"delegation"`
	LocalEnvironment      Snapshot               `json:"local_environment"`
	RepositoryUnits       Snapshot               `json:"repository_units"`
	CommitHook            CommitHookSnapshot     `json:"commit_hook"`
	AcknowledgementState  AcknowledgementState   `json:"acknowledgement_state"`
	AcknowledgementAction *AcknowledgementAction `json:"acknowledgement_action,omitempty"`
	AuthorizationEligible bool                   `json:"authorization_eligible"`
	HookTiming            hookmetrics.Snapshot   `json:"hook_timing"`
}

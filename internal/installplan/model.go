// Package installplan builds read-only installation/preflight plans. Plans
// describe capability and scope, never ownership, user trust or write authority.
package installplan

import (
	"time"

	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/installunit"
	"github.com/lcgyl/tenetora/internal/projectdiscovery"
)

const Format = "tenetora-go-install-plan-v1"

type Options struct {
	codexProjectCompanion                               bool
	dshLooseSkills                                      bool
	machineUpgrade                                      bool
	Root                                                string
	Homes                                               installregistry.Homes
	Tools                                               string
	Scope                                               string
	Existing                                            bool
	Action                                              string
	Version                                             string
	Mode                                                string
	Force                                               bool
	AllowSkillsOnly, RequireFull, DryRun, PruneShadowed bool
	// TakeoverLegacy permits the explicit legacy-to-native bootstrap path. It
	// never turns an unverified resource into an owned resource; the machine
	// coordinator must first prove a complete historical Tenetora source.
	TakeoverLegacy         bool
	CodexHooks             string
	CodexLegacyRepair      bool
	AllowTrackedCodexHooks bool
	Environment            map[string]string
	Now                    time.Time
	Discoveries            []projectdiscovery.Discovery
}

type Check struct {
	// Recovery is an advisory observation of this unit's own unfinished work.
	// It neither changes the raw host observation nor grants surface ownership.
	Recovery *installunit.RecoveryAssessment `json:"recovery,omitempty"`
	// SharedConfigMerge describes a revalidated merge opportunity, not file
	// ownership or permission to publish the resulting configuration.
	SharedConfigMerge     bool                          `json:"shared_config_merge,omitempty"`
	Tool                  string                        `json:"tool"`
	Scope                 string                        `json:"scope"`
	Maximum               string                        `json:"maximum"`
	Planned               string                        `json:"planned"`
	ExpectedVersion       string                        `json:"expected_version"`
	ExistingVersion       string                        `json:"existing_version,omitempty"`
	VersionMatchesPackage *bool                         `json:"version_matches_package,omitempty"`
	Detected              bool                          `json:"detected"`
	CLIPath               string                        `json:"cli_path,omitempty"`
	PluginAPI             string                        `json:"plugin_api"`
	Writable              bool                          `json:"writable"`
	InstallRoot           string                        `json:"install_root"`
	DSHUnitID             string                        `json:"dsh_unit_id,omitempty"`
	DSHLooseSkills        bool                          `json:"dsh_loose_skills,omitempty"`
	WriteRoots            []string                      `json:"write_roots"`
	HookMode              string                        `json:"hook_mode"`
	HooksState            string                        `json:"hooks_state"`
	CodexProjectCompanion bool                          `json:"codex_project_companion,omitempty"`
	CodexOwnedFallback    bool                          `json:"codex_owned_fallback,omitempty"`
	CodexHookRetirement   bool                          `json:"codex_hook_retirement,omitempty"`
	RuntimeRole           string                        `json:"runtime_role"`
	RuntimeOwnerScope     string                        `json:"runtime_owner_scope,omitempty"`
	RuntimePruneScopes    []string                      `json:"runtime_prune_scopes"`
	FallbackAccepted      bool                          `json:"fallback_accepted"`
	NeedsConfirmation     bool                          `json:"needs_confirmation"`
	DegradedReason        string                        `json:"degraded_reason,omitempty"`
	Blocker               string                        `json:"blocker,omitempty"`
	Remediation           string                        `json:"remediation,omitempty"`
	Observed              environmentstatus.ToolInstall `json:"observed"`
}

type Governance struct {
	Planned        string `json:"planned"`
	Classification string `json:"classification"`
	Code           string `json:"code"`
	Blocker        string `json:"blocker,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
}

type Unit struct {
	Key            string              `json:"key"`
	Kind           string              `json:"kind"`
	ProjectPath    string              `json:"project_path"`
	Targets        map[string][]string `json:"targets"`
	RuntimeOwners  map[string]string   `json:"runtime_owners"`
	GovernanceOnly bool                `json:"governance_only"`
	Governance     Governance          `json:"project_governance"`
	Checks         []Check             `json:"checks"`
	Overall        string              `json:"overall"`
	Ready          bool                `json:"ready"`
}

type Plan struct {
	Action                 string   `json:"action"`
	Format                 string   `json:"format"`
	Phase                  string   `json:"phase"`
	PackageVersion         string   `json:"package_version"`
	ProjectPath            string   `json:"project_path"`
	Scope                  string   `json:"scope"`
	Existing               bool     `json:"existing"`
	DryRun                 bool     `json:"dry_run"`
	Mode                   string   `json:"mode"`
	Force                  bool     `json:"force"`
	TakeoverLegacy         bool     `json:"takeover_legacy,omitempty"`
	AllowSkillsOnly        bool     `json:"allow_skills_only"`
	RequireFull            bool     `json:"require_full"`
	CodexHooks             string   `json:"codex_hooks"`
	AllowTrackedCodexHooks bool     `json:"allow_tracked_codex_hooks"`
	PruneShadowed          bool     `json:"prune_shadowed"`
	DiscoveryScope         string   `json:"discovery_scope"`
	ReadOnly               bool     `json:"read_only"`
	Overall                string   `json:"overall"`
	Ready                  bool     `json:"ready"`
	NeedsConfirmation      bool     `json:"needs_confirmation"`
	Units                  []Unit   `json:"units"`
	SurfaceCount           int      `json:"surface_count"`
	GovernanceCount        int      `json:"governance_count"`
	WorkCount              int      `json:"work_count"`
	ProjectCount           int      `json:"project_count"`
	StaleProjects          []string `json:"stale_projects"`
	DiscoveredProjects     []string `json:"discovered_projects"`
	RegistryRevision       uint64   `json:"registry_revision"`
	AuthorizationEligible  bool     `json:"authorization_eligible"`
	Limitations            []string `json:"limitations"`
	// Resource classification is supplied by the same read-only inspector used
	// by maintenance. It is not replacement or deletion authorization.
	RuntimeResources *installownership.Report `json:"runtime_resources,omitempty"`
}

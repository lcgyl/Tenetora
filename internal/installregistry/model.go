// Package installregistry stores machine-local installation inventory. Registry
// entries describe observations and preferences, never execution authority.
package installregistry

import "context"

const (
	Format        = "tenetora-go-installation-registry-v1"
	SchemaVersion = 1
	RegistryPath  = "state/go-v1/installations.json"
	LockPath      = "state/go-v1/.installations.lock"
	MaxProjects   = 2048
	MaxBytes      = 1024 * 1024
)

// Config is supplied by the caller; the storage layer never reads process
// environment or searches a real user home on its own.
type Config struct {
	UserHome     string
	OSUserHome   string
	RuntimeHome  string
	RegistryHome string
}

type Homes struct {
	UserHome     string `json:"user_home"`
	OSUserHome   string `json:"os_user_home"`
	RuntimeHome  string `json:"runtime_home"`
	RegistryHome string `json:"registry_home"`
	LegacyHome   string `json:"legacy_home"`
}

type Options struct {
	Homes            Homes
	ExpectedRevision *uint64
	// BeforeCommit is a read-only input fence, invoked while the registry lock
	// is held. It must not reenter registry mutations or initialize a project.
	BeforeCommit func(context.Context) error
}

type Governance struct {
	State             string `json:"state"`
	Layout            string `json:"layout"`
	Classification    string `json:"classification"`
	SourceFingerprint string `json:"source_fingerprint,omitempty"`
}

type ProjectRegistration struct {
	Path       string              `json:"path"`
	Surfaces   map[string][]string `json:"surfaces"`
	Governance *Governance         `json:"governance,omitempty"`
}

type ProjectEntry struct {
	ProjectID  string              `json:"project_id"`
	Path       string              `json:"path"`
	Surfaces   map[string][]string `json:"surfaces"`
	Governance *Governance         `json:"governance,omitempty"`
	LastSeenAt string              `json:"last_seen_at"`
}

type Global struct {
	Surfaces     map[string][]string `json:"surfaces"`
	IgnoredTools []string            `json:"ignored_tools"`
	LastSeenAt   string              `json:"last_seen_at"`
}

type Document struct {
	Format          string         `json:"format"`
	SchemaVersion   int            `json:"schema_version"`
	HomeFingerprint string         `json:"home_fingerprint"`
	Revision        uint64         `json:"revision"`
	UpdatedAt       string         `json:"updated_at"`
	Global          Global         `json:"global"`
	Projects        []ProjectEntry `json:"projects"`
}

type Snapshot struct {
	RegistryPath string   `json:"registry"`
	Present      bool     `json:"present"`
	Document     Document `json:"document"`
}

type Mutation struct {
	Status             string   `json:"status"`
	Changed            bool     `json:"changed"`
	OperationCommitted bool     `json:"operation_committed"`
	Snapshot           Snapshot `json:"snapshot"`
	Selected           []string `json:"selected"`
}

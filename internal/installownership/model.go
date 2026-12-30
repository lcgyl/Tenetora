// Package installownership provides one read-only, versioned view of runtime
// installation resources. An ownership finding is not permission to execute,
// delete, replace or adopt anything. Writers still need their own authorization,
// locks, point-of-use filesystem proofs and recoverable transaction.
package installownership

import (
	"context"
	"errors"
	"io/fs"
	"sync"
)

const Contract = "tenetora-installation-ownership-v1"

const (
	OwnedNative             = "owned-native"
	OwnedLegacy             = "owned-legacy"
	UserData                = "user-data"
	Unknown                 = "unknown"
	Modified                = "modified"
	Incomplete              = "incomplete"
	ForeignHome             = "foreign-home"
	LegacyUnverified        = "legacy-unverified"
	SourceVerifiedUnclaimed = "source-verified-unclaimed"
	Redirected              = "redirected"
)

var ErrChanged = errors.New("installation ownership inputs changed; inspect and plan again")
var ErrSnapshotUnavailable = errors.New("installation snapshot cannot be revalidated on this platform")

type Options struct {
	// Home is explicit. There is no environment-derived fallback or home search.
	Home string
}

type Identity struct {
	Version                string `json:"version"`
	ReleaseID              string `json:"release_id"`
	OS                     string `json:"os"`
	Arch                   string `json:"arch"`
	ManifestSHA256         string `json:"manifest_sha256"`
	SourceSHA256           string `json:"source_sha256"`
	PlatformResourceSHA256 string `json:"platform_resource_sha256"`
	SourceVerified         bool   `json:"source_verified"`
	CurrentPlatform        bool   `json:"current_platform"`
}

// LegacySource records the existing release-store input contract, not a new
// database or permission to resume its old runtime/transactions. Historical
// manifests have no home_fingerprint: their immediate-child location and exact
// complete inventory provide the original managed-source relationship.
type LegacySource struct {
	Format         string `json:"format"`
	Version        string `json:"version"`
	AdapterVersion string `json:"adapter_version"`
	Path           string `json:"path"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

type Resource struct {
	// Path is relative to the explicitly selected home; "." is the home itself.
	Path       string `json:"path"`
	Role       string `json:"role"`
	Kind       string `json:"kind"`
	Ownership  string `json:"ownership"`
	Reason     string `json:"reason"`
	Mode       uint32 `json:"mode"`
	Size       int64  `json:"size,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
	// Opaque means descendants/contents were deliberately not inspected. Such a
	// resource is always protected, including when it is a familiar data folder.
	Opaque bool `json:"opaque"`
	// Eligibility is a per-resource fact, never recursive authority inferred
	// from an ancestor. Neither flag allows a writer to remove user data.
	BackupEligible  bool `json:"backup_eligible"`
	ReplaceEligible bool `json:"replace_eligible"`
}

type Diagnostic struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Report struct {
	Format          string `json:"format"`
	Home            string `json:"home"`
	HomeFingerprint string `json:"home_fingerprint"`
	Layout          string `json:"layout"`
	// RuntimeResourcesVerified covers the explicit receipt/source/executable/
	// launcher relation only. No executable has run; opaque home data is outside
	// this fact and remains protected regardless of this value.
	RuntimeResourcesVerified bool           `json:"runtime_resources_verified"`
	Identity                 *Identity      `json:"identity,omitempty"`
	LegacySources            []LegacySource `json:"legacy_sources,omitempty"`
	Resources                []Resource     `json:"resources"`
	Diagnostics              []Diagnostic   `json:"diagnostics"`
	SnapshotSHA256           string         `json:"snapshot_sha256,omitempty"`
	SnapshotAvailable        bool           `json:"snapshot_available"`
	Snapshot                 Snapshot       `json:"-"`
}

// Snapshot is an in-process, read-only input selection. It is not a persistent
// proof or a transaction authorization. JSON cannot create one. It covers
// inspected resource facts and a bounded set of retained native execution
// inputs/metadata, not opaque preserved subtrees. POSIX link identity keeps its
// existing FileInfo/ReadLink fence; no cross-platform retained link is claimed.
// Legacy/source-list facts are re-inspected, not 4096 retained handles. A writer
// must capture/verify its own actual resources at mutation time. Call Close.
type Snapshot struct{ selection *selection }

type selection struct {
	mu      sync.Mutex
	closed  bool
	check   func(context.Context) error
	closeFn func() error
	home    string
	parent  fs.FileInfo
	root    fs.FileInfo
	digest  string
	infos   map[string]fs.FileInfo
}

// Close releases the selection's retained native input/metadata witnesses.
// Copies alias the same resource owner; Close is idempotent and serializes with
// Revalidate. A closed/serialized snapshot cannot authenticate a later plan.
func (s Snapshot) Close() error {
	if s.selection == nil {
		return nil
	}
	selected := s.selection
	selected.mu.Lock()
	defer selected.mu.Unlock()
	if selected.closed {
		return nil
	}
	selected.closed = true
	if selected.closeFn != nil {
		return selected.closeFn()
	}
	return nil
}

// Close releases this report's original in-process selection. It does not
// alter its displayed historical facts or confer any mutation authority.
func (r Report) Close() error { return r.Snapshot.Close() }

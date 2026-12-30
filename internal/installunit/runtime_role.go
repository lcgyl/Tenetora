package installunit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
)

// RuntimeRole is the original selected runtime role. It grants no ownership,
// host activation or trust. Empty records retain the old effective shape.
type RuntimeRole string

const (
	RuntimeEffective        RuntimeRole = "effective"
	RuntimeSkillsOnlyShadow RuntimeRole = "skills-only-shadow"
)

type runtimeRoleRecord struct {
	Role       RuntimeRole `json:"role"`
	OwnerScope string      `json:"owner_scope"`
}

func runtimeRecordShadow(r *runtimeRoleRecord) bool {
	return r != nil && r.Role == RuntimeSkillsOnlyShadow
}
func (s *selected) runtimeShadow() bool {
	return runtimeAdapter(s.options.Tool) && s.options.RuntimeRole == RuntimeSkillsOnlyShadow
}
func validateRuntimeRequest(o Options) error {
	if !runtimeAdapter(o.Tool) {
		if o.RuntimeRole != "" && o.RuntimeRole != RuntimeEffective || o.RuntimeOwnerScope != "" {
			return ErrConflict
		}
		return nil
	}
	if o.RuntimeRole != "" && o.RuntimeRole != RuntimeEffective && o.RuntimeRole != RuntimeSkillsOnlyShadow {
		return ErrConflict
	}
	owner := o.RuntimeOwnerScope
	if o.RuntimeRole == RuntimeSkillsOnlyShadow {
		if owner != "global" && owner != "project" || owner == o.Scope {
			return ErrConflict
		}
	} else if owner != "" && owner != o.Scope {
		return ErrConflict
	}
	return nil
}
func (s *selected) runtimeRecord() *runtimeRoleRecord {
	if !runtimeAdapter(s.options.Tool) || s.options.RuntimeRole == "" && s.options.RuntimeOwnerScope == "" {
		return nil
	}
	role := s.options.RuntimeRole
	if role == "" {
		role = RuntimeEffective
	}
	owner := s.options.RuntimeOwnerScope
	if owner == "" {
		owner = s.options.Scope
	}
	return &runtimeRoleRecord{Role: role, OwnerScope: owner}
}
func (s *selected) validateRuntimeRecord(r *runtimeRoleRecord) error {
	if r == nil {
		return nil
	}
	if !runtimeAdapter(s.options.Tool) || r.Role != RuntimeEffective && r.Role != RuntimeSkillsOnlyShadow {
		return ErrConflict
	}
	o := s.options
	o.RuntimeRole = r.Role
	o.RuntimeOwnerScope = r.OwnerScope
	if r.OwnerScope == "" {
		return ErrConflict
	}
	return validateRuntimeRequest(o)
}
func (s *selected) sameRuntimeRole(r *runtimeRoleRecord) bool {
	want := s.runtimeRecord()
	if r == nil {
		return want == nil || want.Role == RuntimeEffective
	}
	return want == nil && r.Role == RuntimeEffective && r.OwnerScope == s.options.Scope || want != nil && *want == *r
}

func (s *selected) canPromoteMachineShadow(current receipt) bool {
	return runtimeAdapter(s.options.Tool) && !s.runtimeShadow() && runtimeRecordShadow(current.Runtime) &&
		allLifecycleCopies(current.Lifecycle) && allLifecycleCopies(s.lifecycle)
}

func (s *selected) canDemoteMachineRuntime(current receipt) bool {
	return s.options.MachineRoleDemotion && s.options.PruneShadowed && s.options.Mode == "copy" &&
		runtimeAdapter(s.options.Tool) && s.runtimeShadow() && !runtimeRecordShadow(current.Runtime) &&
		current.Revision != 0 && allLifecycleCopies(current.Lifecycle) && allLifecycleCopies(s.lifecycle)
}

// Historical resource shape follows its own sealed role and source. The
// current renderer is never used to invent historical bytes or ownership.
func (s *selected) runtimeRecordView(r *runtimeRoleRecord) *selected {
	if !runtimeAdapter(s.options.Tool) {
		return s
	}
	clone := *s
	clone.options = s.options
	clone.options.RuntimeRole = RuntimeEffective
	clone.options.RuntimeOwnerScope = s.options.Scope
	if r != nil {
		clone.options.RuntimeRole = r.Role
		clone.options.RuntimeOwnerScope = r.OwnerScope
	}
	clone.resources = nil
	for _, value := range s.resources {
		if value.Path != s.primaryRuntimePath() {
			clone.resources = append(clone.resources, value)
		}
	}
	if !clone.runtimeShadow() {
		clone.resources = append(clone.resources, resource{Path: s.primaryRuntimePath(), Mode: 0600})
	}
	slices.SortFunc(clone.resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return &clone
}
func (s *selected) shadowDesiredResources(source sourceIdentity, modes *lifecycleModes) ([]resource, error) {
	resources, err := lifecycleResources(path.Join(s.binding.Target, "skills"), source.Version)
	if err != nil {
		return nil, err
	}
	paths, err := s.lifecyclePaths(source, modes)
	if err != nil {
		return nil, err
	}
	for n := range resources {
		if paths[resources[n].Path] {
			continue
		}
		replaced := false
		for _, item := range modes.Skills {
			if item.Kind == "symlink" && strings.HasPrefix(resources[n].Path, item.Path+"/") {
				resources[n].Path = item.Backing + strings.TrimPrefix(resources[n].Path, item.Path)
				replaced = true
				break
			}
		}
		if !replaced {
			return nil, ErrConflict
		}
	}
	slices.SortFunc(resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return resources, nil
}
func (s *selected) runtimeFeedback(r *Result) {
	spec := s.runtimeRecord()
	if spec == nil {
		return
	}
	r.RuntimeRole, r.RuntimeOwnerScope = spec.Role, spec.OwnerScope
	if s.runtimeShadow() {
		r.Capability = "SKILLS_ONLY"
		r.HookMode = "skills-only-shadow"
		r.RuntimeActivation = "unknown"
		r.HostAssociation = "unknown"
		r.ProjectGitExclude = ""
	}
}

// The common lock is acquired before a target lock by mutating single-unit
// requests only. The owner check reads exactly the original global/selected
// project pair, never scans other projects or treats presence as ownership.
func (s *selected) checkRuntimeOwner(ctx context.Context) error {
	if !runtimeAdapter(s.options.Tool) || s.unlockRuntime == nil && s.machinePrepared == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	present, err := s.peerRuntimeConfigured(ctx)
	if err != nil {
		return err
	}
	if s.runtimeShadow() {
		if s.options.MachineRoleDemotion && s.machinePrepared != nil && s.options.machineMembership != nil {
			if present {
				return fmt.Errorf("replacement runtime appeared before retiring the previous owner: %w", ErrConflict)
			}
			return nil
		}
		if !present {
			return fmt.Errorf("runtime-owner-changed: %w", ErrConflict)
		}
		// Observing a peer does not authorize retirement of this unit.
		return nil
	}
	if present {
		return fmt.Errorf("runtime-owner-changed: configured runtime in %s scope; %w", s.peerRuntimeOptions().Scope, ErrConflict)
	}
	return nil
}

func (s *selected) peerRuntimeOptions() Options {
	peer := s.options
	peer.TargetRoot = ""
	peer.Scope = "global"
	if s.options.Scope == "global" {
		peer.Scope = "project"
	}
	return peer
}

func (s *selected) peerRuntimeConfigured(ctx context.Context) (bool, error) {
	peer := s.peerRuntimeOptions()
	target, err := selectedTarget(peer)
	if err != nil {
		return false, err
	}
	return runtimeConfigured(ctx, peer, target)
}
func runtimeConfigured(ctx context.Context, o Options, target string) (bool, error) {
	names := []string{"plugins/tenetora.js", "plugin/tenetora.js", "plugin/tenetora.ts", "plugin/agent-harness.js", "plugin/agent-harness.ts", "plugins/agent-harness.js", "plugins/agent-harness.ts", "plugins/tenetora.ts"}
	if o.Tool == "pi" {
		names = []string{"extensions/tenetora.ts", "extensions/agent-harness.ts", "extensions/agent-harness.js", "extensions/tenetora.js"}
	}
	if o.Tool == "cursor" {
		names = []string{"hooks.json"}
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		file := filepath.Join(target, filepath.FromSlash(name))
		_, err := os.Lstat(file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		// Unreadable or non-regular configured sources still select an owner;
		// neither their bytes nor their presence can be borrowed as ownership.
		if err != nil {
			return true, nil
		}
		if o.Tool != "cursor" {
			return true, nil
		}
		store, e := safeio.Open(target)
		if e != nil {
			return true, nil
		}
		raw, v, e := store.SelectInput(ctx, name, maxFileBytes, safeio.InputAuthored)
		if e != nil {
			_ = store.Close()
			return true, nil
		}
		defs, e := cursorintegration.ExpectedDefinitions(o.Homes.RuntimeHome, runtime.GOOS)
		configured := true
		if e == nil {
			a := cursorintegration.AssessConfig(raw, defs)
			// A valid authored document can remain after the last managed
			// hook is retired. Partial or malformed managed hooks still
			// occupy the runtime slot.
			configured = a.NativeEntries > 0 || a.Reason != "cursor-native-hooks-incomplete"
		}
		e = v.Check(ctx, store, name)
		_ = v.Close()
		_ = store.Close()
		if e != nil {
			return false, e
		}
		return configured, nil
	}
	return false, nil
}

func (s *selected) prepareRuntimeRole(ctx context.Context, current receipt) error {
	if !s.runtimeShadow() {
		return nil
	}
	if runtimeRecordShadow(current.Runtime) || current.Revision == 0 || emptyRestoredLifecycle(current) {
		return nil
	}
	if !s.options.PruneShadowed {
		return fmt.Errorf("runtime shadow transition requires explicit managed pruning: %w", ErrConflict)
	}
	if s.options.Tool == "cursor" {
		return nil
	} // Its actual authored Before is selected by observeCursor.
	for _, p := range current.Resources {
		if p.Path == s.primaryRuntimePath() {
			if err := s.target.CheckPublication(ctx, p); err != nil {
				return err
			}
			return nil
		}
	}
	return ErrConflict
}
func (s *selected) runtimeRetirement(record *runtimeRoleRecord, name string) bool {
	return runtimeRecordShadow(record) && windowsPrivateRuntimeAdapter(s.options.Tool) && name == s.primaryRuntimePath()
}

func (s *selected) checkMachineRetiredRuntime(ctx context.Context, proof safeio.PublicationProof) error {
	if s.target.CheckPublication(ctx, proof) == nil {
		return nil
	}
	if _, err := s.target.EntryKind(proof.Path); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrRecovery, err)
	}
	return s.target.CheckPublicationFile(ctx, proof, proof.Anchor)
}
func (s *selected) retireRuntimeRole(ctx context.Context, o *operation, current receipt) error {
	if s.options.Tool == "cursor" {
		return nil
	} // Exact projection replacement uses the shared publication journal.
	if !s.runtimeShadow() || current.Revision == 0 || runtimeRecordShadow(current.Runtime) || emptyRestoredLifecycle(current) {
		return nil
	}
	if err := s.prepareRuntimeRole(ctx, current); err != nil {
		return err
	}
	for _, p := range current.Resources {
		if p.Path == s.primaryRuntimePath() {
			// The retained prior receipt and immutable intent authenticate this exact
			// file. A configured owner elsewhere supplies no retirement authority.
			if err := s.target.CheckPublication(ctx, p); err != nil {
				return err
			}
			o.Entries = append(o.Entries, entry{Path: p.Path, Previous: &p})
			if err := s.saveOperation(ctx, o); err != nil {
				return err
			}
			n := len(o.Entries) - 1
			if err := checkpoint(ctx, s.options, "before-retire:"+p.Path); err != nil {
				return err
			}
			if err := s.target.RemovePublishedWithProof(ctx, p, maxFileBytes, func(proof safeio.RemovalProof) error {
				o.Entries[n].Retirement = &proof
				o.removalObserved = true
				return s.saveOperation(ctx, o)
			}); err != nil {
				return err
			}
			kept := o.Proposal.Resources[:0]
			for _, proof := range o.Proposal.Resources {
				if proof.Path != p.Path {
					kept = append(kept, proof)
				}
			}
			o.Proposal.Resources = kept
			if err := s.saveOperation(ctx, o); err != nil {
				return err
			}
			return checkpoint(ctx, s.options, "after-retire:"+p.Path)
		}
	}
	return ErrConflict
}

// Only the exact execution source may authenticate an unterminated intent
// against current embedded bytes. Render that source's recorded role/modes,
// independently of this retry's desired role. Older sources still need exact
// authenticated historical versions in selectController; no renderer bridge.
func (s *selected) controllerCurrentResourcesMatch(ctx context.Context, i intent) bool {
	if s.dsh != nil && !s.dshCurrentProjectionMatches(i) {
		return false
	}
	if !runtimeAdapter(s.options.Tool) && !(runtime.GOOS == "windows" && supportedLifecycleScope(s.options.Tool, s.options.Scope)) {
		return s.controllerResourcesMatch(i, s.resources)
	}
	if i.Source != s.executionIdentity || s.validateRuntimeRecord(i.Runtime) != nil {
		return false
	}
	view := s.runtimeRecordView(i.Runtime)
	expected, err := view.baseResourcesFromSource(ctx, s.binding.Target, i.Source.Version, i.Source.ManifestSHA256, i.Source.SourceSHA256)
	if err != nil {
		return false
	}
	modes := i.Lifecycle
	if modes == nil {
		modes = s.legacyCopyModes()
	}
	if _, err := s.lifecyclePaths(i.Source, modes); err != nil {
		return false
	}
	for n := range expected {
		// Historical Cursor projections use their immutable terminal witness;
		// an unterminated current-source intent must match today's renderer.
		if s.cursorHooks(expected[n].Path) && (i.Cursor == nil || expected[n].SHA256 != digest(i.Cursor.ManagedJSON)) {
			return false
		}
		for _, item := range modes.Skills {
			if item.Kind == "symlink" && strings.HasPrefix(expected[n].Path, item.Path+"/") {
				expected[n].Path = item.Backing + strings.TrimPrefix(expected[n].Path, item.Path)
				break
			}
		}
	}
	slices.SortFunc(expected, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return s.controllerResourcesMatch(i, expected)
}

package installcoord

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// CreatedDirectory is diagnostic creation history, never cleanup authority.
type CreatedDirectory struct {
	Path     string `json:"path"`
	NativeID string `json:"native_id"`
}

type PreparationFacts struct {
	Before              TargetFacts                      `json:"before"`
	Created             []CreatedDirectory               `json:"created,omitempty"`
	SelectedAfterCreate []safeio.DirectorySelectionFacts `json:"selected_after_create,omitempty"`
	Uncertain           []string                         `json:"uncertain,omitempty"`
	Prepared            bool                             `json:"prepared"`
}

type createdDirectory struct {
	path      string
	root      *os.Root
	metadata  *safeio.MetadataVersion
	id        string
	selection *safeio.DirectorySelection
}

// PreparedTarget retains creator-attested roots or an explicitly requested
// selected-after-create continuation. It never changes its original Before.
// Selected containers are always preserved and provide no creator authority.
type PreparedTarget struct{ state *preparedState }

type preparedState struct {
	mu      sync.Mutex
	target  *Target
	lease   *Lease
	created []createdDirectory
	facts   PreparationFacts
	closed  bool
}

func (*PreparedTarget) String() string   { return "prepared machine target (sealed)" }
func (*PreparedTarget) GoString() string { return "prepared machine target (sealed)" }

// Prepare may create business containers. The machine coordinator must first
// durably persist the complete operation Before inventory. Neither this opaque
// lease nor a caller callback is itself evidence of that durability boundary.
// On error a nonnil result retains known and uncertain scenes for reporting;
// Close releases handles and never removes a scene.
func (t *Target) Prepare(ctx context.Context, lease *Lease) (*PreparedTarget, error) {
	return t.prepare(ctx, lease, false)
}

// PrepareSelected explicitly permits post-mkdir selection of an empty private
// namespace. The original absent Before remains absent in facts; only the new
// SelectedAfterCreate observations continue the lease. It never grants directory
// cleanup or claims to detect a same-user empty replacement before first pin.
func (t *Target) PrepareSelected(ctx context.Context, lease *Lease) (*PreparedTarget, error) {
	return t.prepare(ctx, lease, true)
}

// PreparePublished stages a single missing target and seals its native
// identity with the machine journal before publication.
func (t *Target) PreparePublished(ctx context.Context, lease *Lease, authorize func(safeio.EmptyDirectoryProof) error) (*PreparedTarget, error) {
	if authorize == nil {
		return nil, safeio.ErrChanged
	}
	if err := lease.Covers(ctx, t); err != nil {
		return nil, err
	}
	s := t.state
	s.mu.Lock()
	if err := s.checkLocked(ctx); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	facts := s.facts
	s.mu.Unlock()
	if facts.Present || len(facts.Missing) != 1 {
		return nil, safeio.ErrChanged
	}
	name := facts.Missing[0]
	// The journal qualifier checks the original targets. Keep the ancestor
	// selection independent so publication does not hold a target lock while
	// that qualifier runs.
	store, err := safeio.Open(facts.Ancestor)
	if err != nil {
		return nil, err
	}
	proof, err := store.PublishEmptyDirectory(ctx, name, facts.AncestorID, func(proof safeio.EmptyDirectoryProof) error {
		if err := lease.Covers(ctx, t); err != nil {
			return err
		}
		return authorize(proof)
	})
	err = errors.Join(err, store.Close())
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, safeio.ErrChanged
	}
	metadata, err := s.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	root, err := s.store.OpenDirectory(name)
	if err != nil {
		return nil, errors.Join(err, metadata.Close())
	}
	prepared := &PreparedTarget{state: &preparedState{target: t, lease: lease,
		created: []createdDirectory{{path: name, root: root, metadata: metadata, id: proof.NativeID}},
		facts:   PreparationFacts{Before: facts, Created: []CreatedDirectory{{Path: facts.Path, NativeID: proof.NativeID}}, Prepared: true}}}
	if err := prepared.state.checkTargetLocked(ctx, s); err != nil {
		return nil, errors.Join(err, prepared.Close())
	}
	if err := lease.registerPrepared(t, prepared); err != nil {
		return nil, errors.Join(err, prepared.Close())
	}
	return prepared, nil
}

func (t *Target) prepare(ctx context.Context, lease *Lease, selectionOnly bool) (out *PreparedTarget, returned error) {
	if err := lease.Covers(ctx, t); err != nil {
		return nil, err
	}
	if t == nil || t.state == nil {
		return nil, safeio.ErrChanged
	}
	s := t.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return nil, err
	}
	facts := s.facts
	facts.Missing = append([]string(nil), facts.Missing...)
	out = &PreparedTarget{state: &preparedState{target: t, lease: lease, facts: PreparationFacts{Before: facts}}}
	p := out.state
	var originalParent *os.Root
	if len(facts.Missing) > 0 {
		originalParent, returned = s.store.RetainDirectory(ctx, ".")
		if returned != nil {
			return out, returned
		}
		defer func() { returned = errors.Join(returned, originalParent.Close()) }()
	}
	for n := range facts.Missing {
		if err := lease.Check(ctx); err != nil {
			return out, err
		}
		if err := s.metadata.CheckDirectory(ctx, s.store, "."); err != nil {
			return out, err
		}
		if err := p.checkParentsLocked(ctx, s); err != nil {
			return out, err
		}
		relative := strings.Join(facts.Missing[:n+1], "/")
		if selectionOnly {
			var selection *safeio.DirectorySelection
			var err error
			if n == 0 {
				selection, err = s.store.CreateAndSelectDirectoryIn(ctx, relative, originalParent)
			} else {
				selection, err = p.created[n-1].selection.CreateChild(ctx, facts.Missing[n])
			}
			if selection == nil {
				p.facts.Uncertain = append(p.facts.Uncertain, filepath.Join(facts.Ancestor, filepath.FromSlash(relative)))
				return out, errors.Join(safeio.ErrChanged, err)
			}
			entry := createdDirectory{path: relative, selection: selection}
			p.created = append(p.created, entry)
			observed, factErr := selection.Facts()
			p.created[len(p.created)-1].id = observed.NativeID
			if observed.SelectedAfterCreate {
				observed.Path = filepath.Join(facts.Ancestor, filepath.FromSlash(relative))
				p.facts.SelectedAfterCreate = append(p.facts.SelectedAfterCreate, observed)
			}
			if err != nil || factErr != nil || !observed.SelectedAfterCreate || !observed.ParentDurabilityConfirmed {
				p.facts.Uncertain = append(p.facts.Uncertain, filepath.Join(facts.Ancestor, filepath.FromSlash(relative)))
				return out, errors.Join(safeio.ErrChanged, err, factErr)
			}
			if err := selection.Check(ctx); err != nil {
				return out, err
			}
			continue
		}
		parent := originalParent
		if n > 0 {
			parent = p.created[n-1].root
		}
		created, err := s.store.CreateDirectoryIn(ctx, relative, parent)
		if created == nil {
			// A failed native handoff may have created a directory. Preserve
			// that uncertainty; an existing peer never becomes ours.
			p.facts.Uncertain = append(p.facts.Uncertain, filepath.Join(facts.Ancestor, filepath.FromSlash(relative)))
			return out, errors.Join(safeio.ErrChanged, err)
		}
		entry := createdDirectory{path: relative, root: created}
		p.created = append(p.created, entry)
		selected := &p.created[len(p.created)-1]
		selected.id, returned = safeio.DirectoryIdentity(created)
		if returned != nil || selected.id == "" {
			p.facts.Uncertain = append(p.facts.Uncertain, filepath.Join(facts.Ancestor, filepath.FromSlash(relative)))
			return out, errors.Join(err, returned, safeio.ErrChanged)
		}
		p.facts.Created = append(p.facts.Created, CreatedDirectory{Path: filepath.Join(facts.Ancestor, filepath.FromSlash(relative)), NativeID: selected.id})
		if err != nil {
			return out, err
		}
		selected.metadata, err = s.store.SelectMetadata(ctx, relative, safeio.MetadataObserve)
		if err != nil {
			return out, err
		}
		observed, err := selected.metadata.Facts()
		if err != nil || observed.Kind != "directory" || observed.NativeID != selected.id {
			return out, errors.Join(safeio.ErrChanged, err)
		}
		if err := selected.metadata.CheckDirectory(ctx, s.store, relative); err != nil {
			return out, err
		}
	}
	p.facts.Prepared = true
	// The Target mutex is already held here. Do not recursively invoke Check.
	if err := p.checkTargetLocked(ctx, s); err != nil {
		p.facts.Prepared = false
		return out, err
	}
	if err := lease.registerPrepared(t, out); err != nil {
		p.facts.Prepared = false
		return out, err
	}
	return out, nil
}

func (p *preparedState) checkTargetLocked(ctx context.Context, t *targetState) error {
	if p.closed || !p.facts.Prepared || t.closed {
		return safeio.ErrChanged
	}
	if err := p.lease.Check(ctx); err != nil {
		return err
	}
	if err := t.metadata.CheckDirectory(ctx, t.store, "."); err != nil {
		return err
	}
	return p.checkParentsLocked(ctx, t)
}

func (p *preparedState) checkParentsLocked(ctx context.Context, t *targetState) error {
	for _, entry := range p.created {
		if entry.selection != nil {
			if err := entry.selection.Check(ctx); err != nil {
				return err
			}
			facts, err := entry.selection.Facts()
			if err != nil || facts.NativeID != entry.id {
				return errors.Join(safeio.ErrChanged, err)
			}
			continue
		}
		if entry.root == nil || entry.metadata == nil {
			return safeio.ErrChanged
		}
		actual, err := safeio.DirectoryIdentity(entry.root)
		if err != nil || actual != entry.id {
			return errors.Join(safeio.ErrChanged, err)
		}
		if err := entry.metadata.CheckDirectory(ctx, t.store, entry.path); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (p *PreparedTarget) Check(ctx context.Context) error {
	if p == nil || p.state == nil {
		return safeio.ErrChanged
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.target.state
	t.mu.Lock()
	defer t.mu.Unlock()
	return s.checkTargetLocked(ctx, t)
}

// HoldRuntimeOwner keeps one producer lock per tool under the machine lease.
// All scopes borrow it until the outer transaction releases its participants.
func (p *PreparedTarget) HoldRuntimeOwner(ctx context.Context, runtimeHome, tool string) error {
	if err := p.Check(ctx); err != nil {
		return err
	}
	if err := safeio.ValidateComponent(tool); err != nil {
		return err
	}
	s := p.state.lease.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return err
	}
	if s.runtimePath != runtimeHome || s.runtimeID == "" {
		return safeio.ErrChanged
	}
	if s.ownerLocks[tool] != nil {
		return nil
	}
	if s.ownerStore == nil {
		// Share DELETE so an authorized whole-home purge can retire this
		// directory while the owner lock is still held. Ownership, identity and
		// content checks are unchanged; only the sharing mode widens.
		store, err := safeio.OpenInput(runtimeHome)
		if err != nil {
			return err
		}
		facts, err := store.NamespaceFacts(ctx)
		if err != nil || len(facts) == 0 || facts[0].NativeID != s.runtimeID {
			return errors.Join(safeio.ErrChanged, err, store.Close())
		}
		s.ownerStore = store
	}
	lock, err := s.ownerStore.LockNative(ctx, "state/go-v1/runtime-owner-"+tool+".lock")
	if err != nil {
		return err
	}
	s.ownerLocks[tool] = lock
	return s.checkLocked(ctx)
}

func (p *PreparedTarget) Facts() (PreparationFacts, error) {
	if p == nil || p.state == nil {
		return PreparationFacts{}, safeio.ErrChanged
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return PreparationFacts{}, safeio.ErrChanged
	}
	f := s.facts
	f.Before.Missing = append([]string(nil), f.Before.Missing...)
	f.Created = append([]CreatedDirectory(nil), f.Created...)
	f.SelectedAfterCreate = append([]safeio.DirectorySelectionFacts(nil), f.SelectedAfterCreate...)
	f.Uncertain = append([]string(nil), f.Uncertain...)
	return f, nil
}

func (p *PreparedTarget) Close() (returned error) {
	if p == nil || p.state == nil {
		return nil
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	for n := len(s.created) - 1; n >= 0; n-- {
		entry := s.created[n]
		if entry.selection != nil {
			returned = errors.Join(returned, entry.selection.Close())
		}
		if entry.metadata != nil {
			returned = errors.Join(returned, entry.metadata.Close())
		}
		if entry.root != nil {
			returned = errors.Join(returned, entry.root.Close())
		}
	}
	return returned
}

// CheckSelectedMetadata binds a producer's actual retained target metadata to
// this opaque continuation. Diagnostic IDs alone cannot supply the selection.
func (p *PreparedTarget) CheckSelectedMetadata(ctx context.Context, store *safeio.Store, path string, version *safeio.MetadataVersion) error {
	if p == nil || p.state == nil || version == nil {
		return safeio.ErrChanged
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.target.state
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := s.checkTargetLocked(ctx, t); err != nil {
		return err
	}
	if err := version.CheckDirectory(ctx, store, path); err != nil {
		return err
	}
	facts, err := version.Facts()
	if err != nil {
		return err
	}
	expected := s.facts.Before.TargetID
	if !s.facts.Before.Present {
		if len(s.created) == 0 {
			return safeio.ErrChanged
		}
		expected = s.created[len(s.created)-1].id
	}
	if facts.Kind != "directory" || facts.NativeID != expected {
		return safeio.ErrChanged
	}
	return s.checkTargetLocked(ctx, t)
}

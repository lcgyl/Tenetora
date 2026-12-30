package safeio

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
)

// DirectorySelectionFacts describe a namespace selected after an exclusive
// mkdir. They never attest its creator or authorize removing the container.
// On Unix, an empty same-user replacement completed before the first native
// observation cannot be distinguished; this is selection at the same trust
// boundary as an initially existing ordinary private directory.
type DirectorySelectionFacts struct {
	Path                      string `json:"path"`
	NativeID                  string `json:"native_id,omitempty"`
	ParentID                  string `json:"parent_id,omitempty"`
	RequestedMode             uint32 `json:"requested_mode"`
	ObservedMode              uint32 `json:"observed_mode,omitempty"`
	SelectionOnly             bool   `json:"selection_only"`
	SelectedAfterCreate       bool   `json:"selected_after_create"`
	EmptyWhenSelected         bool   `json:"empty_when_selected"`
	ContinuationReady         bool   `json:"continuation_ready"`
	ParentDurabilityConfirmed bool   `json:"parent_durability_confirmed"`
	ContainersPreserved       bool   `json:"containers_preserved"`
}

type directorySelectionState struct {
	mu                      sync.Mutex
	store                   *Store // Borrowed; it must remain open through this selection.
	path, parentPath, name  string
	parent, root            *os.Root
	parentVersion, version  *MetadataVersion
	facts                   DirectorySelectionFacts
	selected, ready, closed bool
}

// DirectorySelection is an opaque observed namespace capability. It cannot be
// constructed from facts and provides no creator or directory-cleanup method.
type DirectorySelection struct{ state *directorySelectionState }

func (*DirectorySelection) String() string   { return "directory selection (sealed)" }
func (*DirectorySelection) GoString() string { return "directory selection (sealed)" }

type directorySelectionHooks struct {
	beforeMkdir, afterMkdir, afterSelect, afterChildSync, afterParentSync func() error
	beforeChild                                                           func() error
}

// CreateAndSelectDirectoryIn exclusively creates one basename through the
// original retained parent, then pins an ordinary empty private namespace.
// This explicit selection API is separate from creator-attested CreateDirectoryIn.
// A nonnil result on error retains any observed handles, but Check refuses an
// unqualified selection. Every created/observed directory is preserved.
func (s *Store) CreateAndSelectDirectoryIn(ctx context.Context, path string, originalParent *os.Root) (*DirectorySelection, error) {
	return s.createAndSelectDirectoryIn(ctx, path, originalParent, nil)
}
func (s *Store) createAndSelectDirectoryIn(ctx context.Context, path string, originalParent *os.Root, hooks *directorySelectionHooks) (out *DirectorySelection, returned error) {
	if originalParent == nil {
		return nil, ErrChanged
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return nil, err
	}
	parts, err := components(path)
	if len(parts) == 0 && err == nil {
		err = ErrChanged
	}
	if err != nil {
		return nil, err
	}
	parentPath := "."
	if len(parts) > 1 {
		parentPath = strings.Join(parts[:len(parts)-1], "/")
	}
	state := &directorySelectionState{store: s, path: path, parentPath: parentPath, name: parts[len(parts)-1], facts: DirectorySelectionFacts{Path: path, RequestedMode: 0700, SelectionOnly: true, ContainersPreserved: true}}
	out = &DirectorySelection{state: state}
	defer func() {
		if returned != nil && state.root == nil {
			returned = errors.Join(returned, out.Close())
			out = nil
		}
	}()
	state.parentVersion, err = s.SelectMetadata(ctx, parentPath, MetadataObserve)
	if err != nil {
		return out, err
	}
	parentFacts, err := state.parentVersion.Facts()
	id, idErr := DirectoryIdentity(originalParent)
	if err != nil || idErr != nil || parentFacts.Kind != "directory" || parentFacts.NativeID != id {
		return out, errors.Join(ErrChanged, err, idErr)
	}
	state.parent, err = originalParent.OpenRoot(".")
	if err != nil {
		return out, err
	}
	state.facts.ParentID = id
	if err := state.checkParent(ctx); err != nil {
		return out, err
	}
	if hooks != nil && hooks.beforeMkdir != nil {
		if err := hooks.beforeMkdir(); err != nil {
			return out, err
		}
	}
	var afterMkdir func() error
	if hooks != nil {
		afterMkdir = hooks.afterMkdir
	}
	state.root, err = createDirectoryForSelection(ctx, state.parent, state.name, afterMkdir)
	var selectedIDErr error
	if state.root != nil {
		state.facts.NativeID, selectedIDErr = DirectoryIdentity(state.root)
	}
	if err != nil || selectedIDErr != nil {
		return out, errors.Join(err, selectedIDErr)
	}
	if state.root == nil {
		return out, ErrChanged
	}
	if err := state.checkParent(ctx); err != nil {
		return out, err
	}
	state.version, err = s.SelectMetadata(ctx, path, MetadataPrivateOwned)
	if err != nil {
		return out, err
	}
	observed, err := state.version.Facts()
	if err != nil {
		return out, err
	}
	if observed.Kind != "directory" || !observed.OwnerVerified || observed.NativeID != state.facts.NativeID {
		return out, ErrChanged
	}
	if err := validateDirectorySelectionMode(observed); err != nil {
		return out, err
	}
	state.facts.ObservedMode = uint32(observed.Mode.Perm())
	file, err := state.root.Open(".")
	if err != nil {
		return out, err
	}
	fileID, idErr := publicationHandleID(file)
	if idErr != nil || fileID != state.facts.NativeID {
		return out, errors.Join(ErrChanged, idErr, file.Close())
	}
	entries, readErr := file.ReadDir(1)
	closeErr := file.Close()
	if len(entries) != 0 || readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil {
		return out, errors.Join(errors.New("directory selection requires an empty ordinary private directory"), readErr, closeErr)
	}
	state.facts.EmptyWhenSelected = true
	state.selected = true
	if err := state.checkSelectedLocked(ctx); err != nil {
		return out, err
	}
	state.facts.SelectedAfterCreate = true
	if hooks != nil && hooks.afterSelect != nil {
		if err := hooks.afterSelect(); err != nil {
			return out, err
		}
	}
	if err := state.checkSelectedLocked(ctx); err != nil {
		return out, err
	}
	if err := syncDirectory(state.root); err != nil {
		return out, err
	}
	if hooks != nil && hooks.afterChildSync != nil {
		if err := hooks.afterChildSync(); err != nil {
			return out, err
		}
	}
	if err := state.checkSelectedLocked(ctx); err != nil {
		return out, err
	}
	if err := syncDirectory(state.parent); err != nil {
		return out, err
	}
	state.facts.ParentDurabilityConfirmed = true
	if hooks != nil && hooks.afterParentSync != nil {
		if err := hooks.afterParentSync(); err != nil {
			return out, err
		}
	}
	if err := state.checkSelectedLocked(ctx); err != nil {
		return out, err
	}
	state.ready = true
	state.facts.ContinuationReady = true
	return out, nil
}
func (s *directorySelectionState) checkParent(ctx context.Context) error {
	if s.closed || s.parent == nil || s.parentVersion == nil {
		return ErrChanged
	}
	if err := s.parentVersion.CheckDirectory(ctx, s.store, s.parentPath); err != nil {
		return err
	}
	id, err := DirectoryIdentity(s.parent)
	if err != nil || id != s.facts.ParentID {
		return errors.Join(ErrChanged, err)
	}
	return ctx.Err()
}
func (s *directorySelectionState) checkSelectedLocked(ctx context.Context) error {
	if !s.selected || s.root == nil || s.version == nil {
		return ErrChanged
	}
	if err := s.checkParent(ctx); err != nil {
		return err
	}
	id, err := DirectoryIdentity(s.root)
	if err != nil || id != s.facts.NativeID {
		return errors.Join(ErrChanged, err)
	}
	if err := s.version.CheckDirectory(ctx, s.store, s.path); err != nil {
		return err
	}
	return s.checkParent(ctx)
}
func (s *directorySelectionState) checkLocked(ctx context.Context) error {
	if !s.ready {
		return ErrChanged
	}
	return s.checkSelectedLocked(ctx)
}
func (d *DirectorySelection) Check(ctx context.Context) error {
	if d == nil || d.state == nil {
		return ErrChanged
	}
	s := d.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocked(ctx)
}
func (d *DirectorySelection) Facts() (DirectorySelectionFacts, error) {
	if d == nil || d.state == nil {
		return DirectorySelectionFacts{}, ErrChanged
	}
	s := d.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DirectorySelectionFacts{}, ErrChanged
	}
	return s.facts, nil
}

// CreateChild uses the selected parent's original native handle. No pathname
// or diagnostic ID can substitute another parent, including after a lock wait.
func (d *DirectorySelection) CreateChild(ctx context.Context, name string) (*DirectorySelection, error) {
	return d.createChild(ctx, name, nil)
}
func (d *DirectorySelection) createChild(ctx context.Context, name string, hooks *directorySelectionHooks) (*DirectorySelection, error) {
	if d == nil || d.state == nil {
		return nil, ErrChanged
	}
	if err := ValidateComponent(name); err != nil {
		return nil, err
	}
	s := d.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkLocked(ctx); err != nil {
		return nil, err
	}
	if hooks != nil && hooks.beforeChild != nil {
		if err := hooks.beforeChild(); err != nil {
			return nil, err
		}
	}
	child, err := s.store.createAndSelectDirectoryIn(ctx, s.path+"/"+name, s.root, hooks)
	parentErr := s.checkLocked(ctx)
	if parentErr != nil && child != nil {
		child.state.mu.Lock()
		child.state.ready = false
		child.state.facts.ContinuationReady = false
		child.state.mu.Unlock()
	}
	return child, errors.Join(err, parentErr)
}

func (d *DirectorySelection) Close() (returned error) {
	if d == nil || d.state == nil {
		return nil
	}
	s := d.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.version != nil {
		returned = errors.Join(returned, s.version.Close())
	}
	if s.parentVersion != nil {
		returned = errors.Join(returned, s.parentVersion.Close())
	}
	if s.root != nil {
		returned = errors.Join(returned, s.root.Close())
	}
	if s.parent != nil {
		returned = errors.Join(returned, s.parent.Close())
	}
	return returned
}

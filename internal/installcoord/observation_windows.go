package installcoord

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// ControlObservation is a read-only original namespace/lock selection. It
// neither acquires the coordinator exclusion nor grants mutation authority.
// A live parent may keep its lease while a child authenticates issued records.
type ControlObservation struct{ state *controlObservationState }
type controlObservationState struct {
	mu            sync.Mutex
	parent        *safeio.Store
	target        *Target
	parentVersion *safeio.MetadataVersion
	lockVersion   *safeio.MetadataVersion
	prefix        string
	parentID      string
	targetID      string
	lockName      string
	closed        bool
}

func ObserveExistingControl(ctx context.Context, home string) (out *ControlObservation, returned error) {
	selected := &ControlObservation{state: &controlObservationState{}}
	defer func() {
		if out == nil {
			returned = errors.Join(returned, selected.Close())
		}
	}()
	var err error
	selected.state.target, err = Capture(ctx, home)
	if err != nil {
		return nil, err
	}
	facts, err := selected.state.target.Facts()
	if err != nil || !facts.Present {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	selected.state.lockName, err = controlLockName(filepath.Base(facts.Path))
	if err != nil {
		return nil, err
	}
	selected.state.parent, err = safeio.OpenInput(filepath.Dir(facts.Path))
	if err != nil {
		return nil, err
	}
	selected.state.parentVersion, err = selected.state.parent.SelectMetadata(ctx, ".", safeio.MetadataOwnedDirectory)
	if err != nil {
		return nil, err
	}
	parentFacts, err := selected.state.parentVersion.Facts()
	if err != nil {
		return nil, err
	}
	selected.state.lockVersion, err = selected.state.parent.SelectMetadata(ctx, selected.state.lockName, safeio.MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	lockFacts, err := selected.state.lockVersion.Facts()
	if err != nil || lockFacts.Kind != "file" || !lockFacts.OwnerVerified || lockFacts.NativeID == "" {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	domain := sha256.Sum256([]byte(parentFacts.NativeID + "/" + lockFacts.NativeID))
	selected.state.prefix = ".tenetora-go-machine-v3-" + hex.EncodeToString(domain[:]) + "."
	selected.state.parentID = parentFacts.NativeID
	selected.state.targetID = facts.TargetID
	if err := selected.Check(ctx); err != nil {
		return nil, err
	}
	return selected, nil
}

func (o *ControlObservation) Check(ctx context.Context) error {
	if o == nil || o.state == nil {
		return safeio.ErrChanged
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.parent == nil || s.target == nil || s.parentVersion == nil || s.lockVersion == nil {
		return safeio.ErrChanged
	}
	return errors.Join(s.target.Check(ctx), s.parentVersion.CheckDirectory(ctx, s.parent, "."), s.lockVersion.Check(ctx, s.parent, s.lockName))
}

// Store is borrowed for original-record reads only; Close owns its lifetime.
func (o *ControlObservation) Store() *safeio.Store {
	if o == nil || o.state == nil {
		return nil
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	return s.parent
}
func (o *ControlObservation) Prefix() string {
	if o == nil || o.state == nil {
		return ""
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ""
	}
	return s.prefix
}
func (o *ControlObservation) ParentID() string {
	if o == nil || o.state == nil {
		return ""
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ""
	}
	return s.parentID
}

func (o *ControlObservation) TargetID() string {
	if o == nil || o.state == nil {
		return ""
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ""
	}
	return s.targetID
}
func (o *ControlObservation) Close() error {
	if o == nil || o.state == nil {
		return nil
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.lockVersion != nil {
		err = errors.Join(err, s.lockVersion.Close())
	}
	if s.parentVersion != nil {
		err = errors.Join(err, s.parentVersion.Close())
	}
	if s.parent != nil {
		err = errors.Join(err, s.parent.Close())
	}
	if s.target != nil {
		err = errors.Join(err, s.target.Close())
	}
	return err
}

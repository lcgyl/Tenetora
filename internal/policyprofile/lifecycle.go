package policyprofile

import (
	"bytes"
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/history"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// These are operation-local original namespace witnesses, not profile owners
// or authority supplied by a serialized configuration file.
type profileDirectory struct {
	path    string
	version *safeio.MetadataVersion
}
type profileSelection struct {
	store             *safeio.Store
	root              *safeio.MetadataVersion
	parents           []profileDirectory
	native            *safeio.MetadataVersion
	marker            *safeio.InputVersion
	recordingSelected bool
}

func profileInputStrong(err error) bool {
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return true
		}
	}
	return false
}
func profileInputMissing(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, safeio.ErrFixedPending) || profileInputStrong(err) {
		return false
	}
	_, fixed := safeio.FixedOutcomeFromError(err)
	return !fixed
}
func profileInputPending(err error) bool {
	return errors.Is(err, safeio.ErrFixedPending) && !profileInputStrong(err)
}
func selectProfile(ctx context.Context, store *safeio.Store) (*profileSelection, error) {
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	s := &profileSelection{store: store, root: root}
	for _, path := range []string{".tenetora", ".tenetora/state"} {
		parent := profileDirectory{path: path}
		parent.version, err = store.SelectMetadata(ctx, path, safeio.MetadataObserve)
		if profileInputMissing(err) {
			parent.version = nil
		} else if err != nil {
			s.close()
			return nil, err
		} else {
			facts, e := parent.version.Facts()
			if e != nil || facts.Kind != "directory" {
				parent.version.Close()
				s.close()
				return nil, errors.Join(safeio.ErrChanged, e)
			}
		}
		s.parents = append(s.parents, parent)
	}
	if err := s.check(ctx); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}
func (s *profileSelection) close() {
	for _, parent := range s.parents {
		if parent.version != nil {
			parent.version.Close()
		}
	}
	if s.marker != nil {
		s.marker.Close()
	}
	if s.native != nil {
		s.native.Close()
	}
	if s.root != nil {
		s.root.Close()
	}
}
func (s *profileSelection) absent(ctx context.Context, path string) error {
	appeared, err := s.store.SelectMetadata(ctx, path, safeio.MetadataObserve)
	if appeared != nil {
		appeared.Close()
	}
	if profileInputMissing(err) {
		return nil
	}
	return errors.Join(safeio.ErrChanged, err)
}
func (s *profileSelection) check(ctx context.Context) error {
	if err := s.root.CheckDirectory(ctx, s.store, "."); err != nil {
		return err
	}
	for _, parent := range s.parents {
		if parent.version == nil {
			if err := s.absent(ctx, parent.path); err != nil {
				return err
			}
		} else if err := parent.version.CheckDirectory(ctx, s.store, parent.path); err != nil {
			return err
		}
	}
	if s.recordingSelected {
		if s.native == nil {
			return s.absent(ctx, stateformat.Directory)
		}
		if err := s.native.CheckDirectory(ctx, s.store, stateformat.Directory); err != nil {
			return err
		}
		if err := s.marker.Check(ctx, s.store, stateformat.Path); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Recording is optional ordinary activity. Its original namespace/marker may
// not be repaired, initialized or borrowed from a later replacement.
func (s *profileSelection) recording(ctx context.Context) (bool, error) {
	if !s.recordingSelected {
		native, err := s.store.SelectMetadata(ctx, stateformat.Directory, safeio.MetadataObserve)
		if profileInputMissing(err) {
			s.recordingSelected = true
		} else if err != nil {
			return false, err
		} else {
			s.native = native
			facts, err := native.Facts()
			if err != nil || facts.Kind != "directory" {
				return false, errors.Join(err, errors.New("native state namespace is unsafe"))
			}
			raw, marker, err := s.store.SelectInput(ctx, stateformat.Path, strictjson.MaxBytes, safeio.InputAuthored)
			if err != nil {
				return false, errors.Join(err, errors.New("existing native state marker is missing; profile cannot repair it"))
			}
			s.marker = marker
			if err := stateformat.Validate(raw, s.store); err != nil {
				return false, err
			}
			s.recordingSelected = true
		}
	}
	if err := s.check(ctx); err != nil {
		return false, err
	}
	if s.native == nil {
		return false, nil
	}
	_, err := history.ReadRetained(ctx, s.store)
	return true, err
}
func (s *profileSelection) prepare(ctx context.Context) error {
	for i := range s.parents {
		if s.parents[i].version != nil {
			continue
		}
		if err := s.check(ctx); err != nil {
			return err
		}
		if err := s.store.EnsureDirectory(ctx, s.parents[i].path); err != nil {
			return err
		}
		version, err := s.store.SelectMetadata(ctx, s.parents[i].path, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		s.parents[i].version = version
		if err := s.check(ctx); err != nil {
			return err
		}
	}
	return nil
}
func (s *profileSelection) lock(ctx context.Context) (func() error, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	_, err := s.store.EntryKind(lockPath)
	if profileInputMissing(err) {
		var proof safeio.PublicationProof
		err = s.store.PublishModeContext(ctx, lockPath, nil, 0600, func(value safeio.PublicationProof) error { proof = value; return s.check(ctx) })
		if proof.Format != "" {
			err = errors.Join(err, s.store.CleanupPublication(context.Background(), proof))
		}
		if err != nil && (!errors.Is(err, fs.ErrExist) || profileInputStrong(err) || errors.Is(err, safeio.ErrFixedPending)) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	release, err := s.store.LockExisting(ctx, lockPath)
	if err != nil {
		return nil, err
	}
	if err := s.check(ctx); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

type profileOutput struct {
	selection *profileSelection
	version   *safeio.InputVersion
	raw       []byte
	mode      fs.FileMode
}

func pinProfileOutput(ctx context.Context, selection *profileSelection, proof safeio.PublicationProof, raw []byte, mode fs.FileMode) (*profileOutput, error) {
	if err := selection.store.CheckPublication(ctx, proof); err != nil {
		return nil, err
	}
	actual, version, err := selection.store.SelectInput(ctx, Path, strictjson.MaxBytes, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	facts, err := version.Facts()
	if err != nil || facts.NativeID != proof.FileID || !bytes.Equal(actual, raw) || facts.Mode.Perm() != mode {
		version.Close()
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	out := &profileOutput{selection: selection, version: version, raw: raw, mode: mode}
	if err := out.check(ctx); err != nil {
		version.Close()
		return nil, err
	}
	return out, nil
}
func (o *profileOutput) check(ctx context.Context) error {
	if err := o.selection.check(ctx); err != nil {
		return err
	}
	facts, err := o.version.Facts()
	if err != nil || facts.Mode.Perm() != o.mode {
		return errors.Join(safeio.ErrChanged, err)
	}
	raw, err := o.selection.store.ReadInput(ctx, Path, strictjson.MaxBytes, o.version)
	if err != nil || !bytes.Equal(raw, o.raw) {
		return errors.Join(safeio.ErrChanged, err)
	}
	return ctx.Err()
}

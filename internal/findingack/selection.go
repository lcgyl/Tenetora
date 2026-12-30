package findingack

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func absent(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedPending, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return false
		}
	}
	return true
}

func pendingInput(err error) bool {
	if !errors.Is(err, safeio.ErrFixedPending) {
		return false
	}
	for _, strong := range []error{safeio.ErrChanged, safeio.ErrFixedConflict, safeio.ErrFixedBusy, safeio.ErrFixedFinalizerRequired, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, strong) {
			return false
		}
	}
	return true
}

type pinnedDirectory struct {
	path    string
	version *safeio.MetadataVersion
}

// A namespace keeps the original root and every present parent. An absent
// target cannot turn a changed selected parent into a new empty document.
type namespace struct {
	store       *safeio.Store
	owned       bool
	directories []pinnedDirectory
}

func selectNamespace(ctx context.Context, store *safeio.Store, owned bool) (*namespace, error) {
	s := &namespace{store: store, owned: owned}
	for _, path := range []string{".", ".tenetora", ".tenetora/state", ".tenetora/state/go-v1"} {
		version, err := s.selectDirectory(ctx, path)
		if absent(err) && path != "." {
			err = nil
		}
		if err != nil {
			s.close()
			return nil, err
		}
		s.directories = append(s.directories, pinnedDirectory{path, version})
	}
	if err := s.check(ctx); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *namespace) selectDirectory(ctx context.Context, path string) (*safeio.MetadataVersion, error) {
	purpose := safeio.MetadataObserve
	if s.owned && path != "." {
		// Preserve the existing ordinary owner policy, including special bits.
		purpose = safeio.MetadataOwnedDirectory
	}
	version, err := s.store.SelectMetadata(ctx, path, purpose)
	if err != nil {
		return nil, err
	}
	facts, err := version.Facts()
	if err != nil || facts.Kind != "directory" || s.owned && path != "." && !facts.OwnerVerified {
		version.Close()
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	return version, nil
}

func (s *namespace) close() {
	if s != nil {
		for n := len(s.directories) - 1; n >= 0; n-- {
			s.directories[n].version.Close()
		}
	}
}

func (s *namespace) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, item := range s.directories {
		if item.version == nil {
			if _, err := s.store.EntryKind(item.path); !absent(err) {
				return errors.Join(safeio.ErrChanged, err)
			}
			continue
		}
		if err := item.version.CheckDirectory(ctx, s.store, item.path); err != nil {
			return err
		}
	}
	return ctx.Err()
}

type rootSelection struct {
	*namespace
	manifest, marker *safeio.InputVersion
	lockVersion      *safeio.InputVersion
}

func selectRoot(ctx context.Context, store *safeio.Store) (*rootSelection, error) {
	space, err := selectNamespace(ctx, store, true)
	if err != nil {
		return nil, err
	}
	selected := &rootSelection{namespace: space}
	fail := func(cause error) (*rootSelection, error) {
		selected.close()
		return nil, cause
	}
	if selected.directories[1].version == nil {
		return fail(errors.New("project governance must exist before acknowledging a finding"))
	}
	raw, version, err := store.SelectInput(ctx, ".tenetora/manifest.json", strictjson.MaxBytes, safeio.InputAuthored)
	selected.manifest = version
	if err != nil {
		return fail(errors.Join(errors.New("current governance manifest must be readable before acknowledgement"), err))
	}
	if _, err := governance.ParseManifest(raw); err != nil {
		return fail(err)
	}
	raw, selected.marker, err = store.SelectInput(ctx, stateformat.Path, strictjson.MaxBytes, safeio.InputAuthored)
	if err == nil {
		if err := stateformat.Validate(raw, store); err != nil {
			return fail(err)
		}
	} else if !absent(err) {
		return fail(err)
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	return selected, nil
}

func (s *rootSelection) close() {
	if s != nil {
		s.lockVersion.Close()
		s.marker.Close()
		s.manifest.Close()
		s.namespace.close()
	}
}

func (s *rootSelection) check(ctx context.Context) error {
	if err := s.namespace.check(ctx); err != nil {
		return err
	}
	if err := s.manifest.Check(ctx, s.store, ".tenetora/manifest.json"); err != nil {
		return err
	}
	if s.marker != nil {
		if err := s.marker.Check(ctx, s.store, stateformat.Path); err != nil {
			return err
		}
	} else if _, err := s.store.EntryKind(stateformat.Path); !absent(err) {
		return errors.Join(safeio.ErrChanged, err)
	}
	if s.lockVersion != nil {
		if err := s.lockVersion.Check(ctx, s.store, LockPath); err != nil {
			return err
		}
	}
	return s.namespace.check(ctx)
}

func (s *rootSelection) prepare(ctx context.Context) error {
	for index, item := range s.directories {
		if item.version != nil {
			continue
		}
		if err := s.check(ctx); err != nil {
			return err
		}
		if err := s.store.EnsureDirectory(ctx, item.path); err != nil {
			return err
		}
		version, err := s.selectDirectory(ctx, item.path)
		if err != nil {
			return err
		}
		s.directories[index].version = version
	}
	return s.check(ctx)
}

func (s *rootSelection) lock(ctx context.Context) (func() error, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if _, err := s.store.EntryKind(LockPath); absent(err) {
		var proof safeio.PublicationProof
		err = s.store.PublishModeContext(ctx, LockPath, nil, 0600, func(value safeio.PublicationProof) error { proof = value; return s.check(ctx) })
		if proof.Format != "" {
			err = errors.Join(err, s.store.CleanupPublication(context.Background(), proof))
		}
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	_, version, err := s.store.SelectInput(ctx, LockPath, 1024, safeio.InputPrivateState)
	if err != nil {
		return nil, err
	}
	s.lockVersion = version
	release, err := s.store.LockExisting(ctx, LockPath)
	if err != nil {
		return nil, err
	}
	if err := s.check(ctx); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

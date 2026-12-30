package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sync"
	"time"
)

// MetadataPurpose is an existing caller's observation policy. No purpose
// reads file contents or establishes execution/deletion authorization.
type MetadataPurpose uint8

const (
	MetadataObserve MetadataPurpose = iota + 1
	MetadataPrivateOwned
	// MetadataOwnedDirectory retains the original ordinary directory policy:
	// current native owner and no untrusted writers. POSIX special mode bits
	// are retained and rechecked, rather than implicitly forbidden. This purpose
	// cannot select a file or enter a metadata-to-byte input bridge.
	MetadataOwnedDirectory
)

// MetadataFacts are observations from the retained original handle. Mode is
// never a Windows ACL proof. OwnerVerified is true only for explicit owned
// purposes, whose policy must still match the caller's resource.
type MetadataFacts struct {
	NativeID      string
	Kind          string
	Mode          fs.FileMode
	Attributes    uint32
	Size          int64
	OwnerVerified bool
}

type metadataObservation struct {
	facts    MetadataFacts
	modified time.Time
	private  string
}

type metadataVersionState struct {
	mu sync.Mutex
	selectionNamespace
	object      *retainedObject
	observation metadataObservation
	purpose     MetadataPurpose
	closed      bool
}

// MetadataVersion retains a present file/directory without reading contents.
// Native access rights differ by platform. Copies share one Close owner;
// no FileInfo can construct this object.
type MetadataVersion struct{ state *metadataVersionState }

func (s *Store) SelectMetadata(ctx context.Context, path string, purpose MetadataPurpose) (*MetadataVersion, error) {
	return s.selectMetadata(ctx, path, purpose, false, nil)
}

// SelectDirectoryMetadata selects the original directory under the same
// identity, native security and parent contract as CheckDirectory. Concurrent
// child-entry changes are not replacement or permission changes. Generic
// SelectMetadata and Check retain their full metadata contract.
func (s *Store) SelectDirectoryMetadata(ctx context.Context, path string, purpose MetadataPurpose) (*MetadataVersion, error) {
	return s.selectMetadata(ctx, path, purpose, true, nil)
}

// afterObservation is a bounded same-package test seam; production passes nil.
func (s *Store) selectMetadata(ctx context.Context, path string, purpose MetadataPurpose, directoryOnly bool, afterObservation func() error) (gateReturned0 *MetadataVersion, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if purpose != MetadataObserve && purpose != MetadataPrivateOwned && purpose != MetadataOwnedDirectory {
		return nil, errors.New("unknown selected metadata purpose")
	}
	var parts []string
	var err error
	if path != "." {
		parts, err = components(path)
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.prepareInputRoot(); err != nil {
		return nil, err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := s.checkInputRoot(); err != nil {
		return nil, err
	}
	state := &metadataVersionState{selectionNamespace: selectionNamespace{store: s, path: path}, purpose: purpose}
	version := &MetadataVersion{state: state}
	fail := func(cause error) (*MetadataVersion, error) {
		return nil, mergeCompletion(cause, version.Close())
	}
	parent := s.root
	name := "."
	if len(parts) > 0 {
		parent, err = state.openParents(parts[:len(parts)-1])
		if err != nil {
			return fail(err)
		}
		name = parts[len(parts)-1]
	}
	var release func() error
	if name != "." {
		release, err = s.inputGateOutsideLocks(ctx, parent,
			func(p *os.Root) (func() error, error) { return fixedReadGateContext(ctx, p, name) },
			s.inputLifetime.RUnlock, s.inputLifetime.RLock)
		if err != nil {
			return fail(err)
		}
		defer func() {
			gateErr := release()
			gateReturnedError = mergeCompletion(gateReturnedError, gateErr)
			if gateErr != nil {
				if gateReturned0 != nil {
					gateReturnedError = mergeCompletion(gateReturnedError, gateReturned0.Close())
					gateReturned0 = nil
				}
			}
		}()

	}
	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	before, err := parent.Lstat(name)
	if err != nil {
		return fail(err)
	}
	if redirected(before) || !before.Mode().IsRegular() && !before.IsDir() || directoryOnly && !before.IsDir() {
		return fail(ErrChanged)
	}
	file, err := openMetadataObject(parent, name, before.IsDir(), purpose)
	if err != nil {
		return fail(errors.Join(ErrChanged, err))
	}
	info, err := file.Stat()
	if err != nil || redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
		file.Close()
		return fail(errors.Join(ErrChanged, err))
	}
	id, err := publicationHandleID(file)
	if err != nil {
		file.Close()
		return fail(err)
	}
	state.object = &retainedObject{file: file, info: info, id: id}
	if err := inputInitialIdentity(before, id); err != nil {
		return fail(err)
	}
	if err := publicationReadIdentity(ctx, parent, name, id); err != nil {
		return fail(err)
	}
	state.observation, err = observeMetadata(file, info, id, purpose)
	if err != nil {
		return fail(err)
	}
	if afterObservation != nil {
		if err := afterObservation(); err != nil {
			return fail(err)
		}
	}
	if err := state.checkObjectMode(ctx, parent, name, directoryOnly); err != nil {
		return fail(err)
	}
	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	if err := publicationReadContextError(ctx); err != nil {
		return fail(err)
	}
	return version, nil
}

func observeMetadata(file *os.File, info fs.FileInfo, id string, purpose MetadataPurpose) (metadataObservation, error) {
	var result metadataObservation
	attributes, err := metadataAttributes(file)
	if err != nil {
		return result, err
	}
	private, err := metadataPurposeState(file, info, purpose)
	if err != nil {
		return result, err
	}
	kind := "file"
	if info.IsDir() {
		kind = "directory"
	}
	result = metadataObservation{facts: MetadataFacts{NativeID: id, Kind: kind, Mode: info.Mode(), Attributes: attributes, Size: info.Size(), OwnerVerified: purpose == MetadataPrivateOwned || purpose == MetadataOwnedDirectory}, modified: info.ModTime(), private: private}
	return result, nil
}

func sameMetadata(before, after metadataObservation) bool {
	return before.facts == after.facts && before.modified.Equal(after.modified) && before.private == after.private
}

func (s *metadataVersionState) checkObject(ctx context.Context, parent *os.Root, name string) error {
	return s.checkObjectMode(ctx, parent, name, false)
}

func (s *metadataVersionState) checkObjectMode(ctx context.Context, parent *os.Root, name string, directoryOnly bool) error {
	s.object.mu.Lock()
	defer s.object.mu.Unlock()
	if s.object.closed {
		return errors.New("selected metadata handle is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkMetadataName(parent, name, s.object, s.purpose); err != nil {
		return err
	}
	info, err := s.object.file.Stat()
	if err != nil || redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
		return errors.Join(ErrChanged, err)
	}
	id, err := publicationHandleID(s.object.file)
	if err != nil || id != s.object.id {
		return errors.Join(ErrChanged, err)
	}
	current, err := observeMetadata(s.object.file, info, id, s.purpose)
	matches := sameMetadata(s.observation, current)
	if directoryOnly {
		before := s.observation
		before.facts.Size = current.facts.Size
		matches = before.facts.Kind == "directory" && current.facts.Kind == "directory" && before.facts == current.facts && before.private == current.private
	}
	if err != nil || !matches {
		return errors.Join(ErrChanged, err)
	}
	if err := checkMetadataName(parent, name, s.object, s.purpose); err != nil {
		return err
	}
	return ctx.Err()
}

func (v *MetadataVersion) Check(ctx context.Context, store *Store, path string) error {
	return v.check(ctx, store, path, false)
}

// CheckDirectory keeps the original directory identity, namespace and native
// permission/attribute profile while allowing child-entry size/time changes.
// Full Check retains its complete metadata contract for every object kind.
func (v *MetadataVersion) CheckDirectory(ctx context.Context, store *Store, path string) error {
	return v.check(ctx, store, path, true)
}

func (v *MetadataVersion) check(ctx context.Context, store *Store, path string, directoryOnly bool) (gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if v == nil || v.state == nil {
		return errors.New("selected metadata version is missing")
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || store != s.store || path != s.path {
		return errors.New("selected metadata is closed or belongs to another store/path")
	}
	if directoryOnly && s.observation.facts.Kind != "directory" {
		return errors.New("directory metadata check requires an original directory")
	}
	store.inputLifetime.RLock()
	defer store.inputLifetime.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkParents(); err != nil {
		return err
	}
	parent := store.root
	if len(s.parents) > 0 {
		parent = s.parents[len(s.parents)-1].root
	}
	name := "."
	if path != "." {
		_, name = splitRelative(path)
		originalID := s.object.id
		release, err := store.inputGateOutsideLocks(ctx, parent,
			func(p *os.Root) (func() error, error) { return fixedReadGateIdentity(ctx, p, name, originalID) },
			func() { store.inputLifetime.RUnlock(); s.mu.Unlock() },
			func() { s.mu.Lock(); store.inputLifetime.RLock() })
		if err != nil {
			return err
		}
		defer func() {
			gateReturnedError = mergeCompletion(gateReturnedError, release())
		}()

	}
	if s.closed || s.object == nil {
		return errors.New("selected metadata is closed")
	}
	if err := s.checkParents(); err != nil {
		return err
	}
	if err := s.checkObjectMode(ctx, parent, name, directoryOnly); err != nil {
		return err
	}
	if err := s.checkParents(); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}

func (v *MetadataVersion) Facts() (MetadataFacts, error) {
	if v == nil || v.state == nil {
		return MetadataFacts{}, errors.New("selected metadata version is missing")
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.inputLifetime.RLock()
	defer s.store.inputLifetime.RUnlock()
	if s.closed || s.store.inputClosed {
		return MetadataFacts{}, errors.New("selected metadata or its store is closed")
	}
	return s.observation.facts, nil
}

func (v *MetadataVersion) Close() error {
	if v == nil || v.state == nil {
		return nil
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return errors.Join(s.object.Close(), s.closeParents())
}

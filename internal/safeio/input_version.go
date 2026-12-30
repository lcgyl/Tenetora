package safeio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// InputPurpose is selected by the existing byte consumer, never by external
// input. Metadata-only user-data inspection does not use this carrier.
type InputPurpose uint8

const (
	InputAuthored InputPurpose = iota + 1
	InputPrivateState
)

// retainedInput is the one opened selection shared by readers and the existing
// SelectedFile/fixedInput owners. It stores no second copy of the input bytes.
type retainedObject struct {
	mu     sync.Mutex
	file   *os.File
	info   fs.FileInfo
	id     string
	closed bool
}

type retainedInput struct {
	*retainedObject
	sha           string
	size          int64
	purpose       InputPurpose
	privateOwned  *metadataObservation
	nativeProfile nativeInputProfile
	profileMode   uint32
	inputSharing  bool
}

func (i *retainedInput) Close() error {
	if i == nil {
		return nil
	}
	err := i.retainedObject.Close()
	if i.nativeProfile != nil {
		err = errors.Join(err, i.nativeProfile.Close())
	}
	return err
}

func (i *retainedObject) Close() error {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil
	}
	i.closed = true
	return i.file.Close()
}

func selectRetainedInput(ctx context.Context, parent *os.Root, name string, limit int64, purpose InputPurpose) ([]byte, *retainedInput, error) {
	return selectRetainedInputChecked(ctx, parent, name, limit, purpose, nil, nil, nil)
}

// A non-nil privateOwned is the sealed metadata from an original retained
// MetadataPrivateOwned object. It is not a new public InputPurpose or a
// FileInfo fallback. The two callbacks are bounded same-package test seams.
func selectRetainedInputChecked(ctx context.Context, parent *os.Root, name string, limit int64, purpose InputPurpose, privateOwned *metadataObservation, afterOpen func(*os.File) error, beforeRead func() error) ([]byte, *retainedInput, error) {
	return selectRetainedInputWithSharing(ctx, parent, name, limit, purpose, privateOwned, afterOpen, beforeRead, false)
}

func selectRetainedInputWithSharing(ctx context.Context, parent *os.Root, name string, limit int64, purpose InputPurpose, privateOwned *metadataObservation, afterOpen func(*os.File) error, beforeRead func() error, inputSharing bool) ([]byte, *retainedInput, error) {
	return selectRetainedInputVersion(ctx, parent, name, limit, purpose, privateOwned, afterOpen, beforeRead, inputSharing, true)
}

func selectRetainedInputVersion(ctx context.Context, parent *os.Root, name string, limit int64, purpose InputPurpose, privateOwned *metadataObservation, afterOpen func(*os.File) error, beforeRead func() error, inputSharing, capture bool) ([]byte, *retainedInput, error) {
	return selectRetainedInputVersionFile(ctx, parent, name, limit, purpose, privateOwned, afterOpen, beforeRead, inputSharing, capture, nil)
}

func selectRetainedInputVersionFile(ctx context.Context, parent *os.Root, name string, limit int64, purpose InputPurpose, privateOwned *metadataObservation, afterOpen func(*os.File) error, beforeRead func() error, inputSharing, capture bool, readFile *os.File) ([]byte, *retainedInput, error) {
	if privateOwned == nil && purpose != InputAuthored && purpose != InputPrivateState {
		return nil, nil, errors.New("unknown selected input purpose")
	}
	if limit <= 0 || limit > 64*1024*1024 {
		return nil, nil, errors.New("selected input exceeds its bound")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || redirected(before) {
		return nil, nil, ErrChanged
	}
	openPurpose := purpose
	if privateOwned != nil {
		openPurpose = InputPrivateState // Acquire READ_CONTROL for the private-owned native profile.
	}
	file, err := openInputLeaf(parent, name, openPurpose)
	if err != nil {
		return nil, nil, errors.Join(ErrChanged, err)
	}
	fail := func(cause error) ([]byte, *retainedInput, error) {
		file.Close()
		return nil, nil, cause
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || redirected(info) {
		return fail(errors.Join(ErrChanged, err))
	}
	id, err := publicationHandleID(file)
	if err != nil {
		return fail(err)
	}
	if err := inputInitialIdentity(before, id); err != nil {
		return fail(err)
	}
	if err := publicationReadIdentity(ctx, parent, name, id); err != nil {
		return fail(err)
	}
	if _, err := selectedInputFileIDAt(parent, name, file, inputSharing); err != nil {
		return fail(errors.Join(ErrChanged, err))
	}
	if afterOpen != nil {
		if err := afterOpen(file); err != nil {
			return fail(err)
		}
	}
	// Purpose validation precedes all byte reads. Ordinary authored inputs do
	// not acquire an internal-state owner-only ACL requirement.
	if err := validateRetainedInputPurpose(file, info, purpose, privateOwned); err != nil {
		return fail(err)
	}
	if _, err := selectedInputFileIDAt(parent, name, file, inputSharing); err != nil {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if beforeRead != nil {
		if err := beforeRead(); err != nil {
			return fail(err)
		}
	}
	if readFile == nil {
		readFile = file
	}
	readerID, err := publicationHandleID(readFile)
	if err != nil || readerID != id {
		return fail(errors.Join(ErrChanged, err))
	}
	// Publication identity checks need the digest and size only. Readers
	// that interpret content still receive the exact bytes of this selection.
	var raw []byte
	var size int64
	var digest string
	if capture {
		raw, err = readBoundedInput(io.NewSectionReader(readFile, 0, limit+1), info.Size(), limit)
		size = int64(len(raw))
	} else {
		size, digest, err = hashRetainedInput(readFile, limit)
	}
	if err != nil || size > limit {
		return fail(errors.Join(err, errors.New("selected input exceeds its bound or is unreadable")))
	}
	if capture {
		digest = contentDigest(raw)
	}
	selected := &retainedInput{retainedObject: &retainedObject{file: file, info: info, id: id}, sha: digest, size: size, purpose: purpose, inputSharing: inputSharing}
	if privateOwned != nil {
		sealed := *privateOwned
		selected.privateOwned = &sealed
	}
	if err := selected.checkWithFile(ctx, parent, name, limit, readFile); err != nil {
		selected.Close()
		return nil, nil, err
	}
	return raw, selected, nil
}

func validateRetainedInputPurpose(file *os.File, info fs.FileInfo, purpose InputPurpose, privateOwned *metadataObservation) error {
	if privateOwned == nil {
		return validateInputPurpose(file, info, purpose)
	}
	id, err := publicationHandleID(file)
	if err != nil || id != privateOwned.facts.NativeID {
		return errors.Join(ErrChanged, err)
	}
	actual, err := file.Stat()
	if err != nil || !actual.Mode().IsRegular() || redirected(actual) {
		return errors.Join(ErrChanged, err)
	}
	observed, err := observeMetadata(file, actual, id, MetadataPrivateOwned)
	if err != nil || !sameMetadata(*privateOwned, observed) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func (i *retainedInput) check(ctx context.Context, parent *os.Root, name string, limit int64) error {
	return i.checkWithFile(ctx, parent, name, limit, nil)
}

// A non-nil file is borrowed only from a live NativeLock. All original input
// identity, content and purpose checks still apply to that exact handle.
func (i *retainedInput) checkWithFile(ctx context.Context, parent *os.Root, name string, limit int64, file *os.File) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return errors.New("selected input is closed")
	}
	if file == nil {
		file = i.file
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if i.nativeProfile != nil {
		if err := i.nativeProfile.Check(); err != nil {
			return err
		}
	}
	id, err := selectedInputFileIDAt(parent, name, file, i.inputSharing)
	if err != nil || id != i.id {
		return errors.Join(ErrChanged, err)
	}
	info, err := file.Stat()
	if err != nil || info.Mode() != i.info.Mode() || info.Size() != i.size {
		return errors.Join(ErrChanged, err)
	}
	if err := validateRetainedInputPurpose(file, info, i.purpose, i.privateOwned); err != nil {
		return err
	}
	if i.size > limit {
		return ErrChanged
	}
	// Hash the original opened file; never read a new public replacement to
	// reconstruct the selected version. The bounded buffer is not a snapshot.
	n, digest, err := hashRetainedInput(file, limit)
	if err != nil || n != i.size || digest != i.sha {
		return errors.Join(ErrChanged, err)
	}
	current, err := file.Stat()
	if err != nil || current.Mode() != i.info.Mode() || current.Size() != i.size {
		return errors.Join(ErrChanged, err)
	}
	if err := validateRetainedInputPurpose(file, current, i.purpose, i.privateOwned); err != nil {
		return err
	}
	if _, err := selectedInputFileIDAt(parent, name, file, i.inputSharing); err != nil {
		return err
	}
	if i.nativeProfile != nil {
		if err := i.nativeProfile.Check(); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func hashRetainedInput(file *os.File, limit int64) (int64, string, error) {
	hash := sha256.New()
	n, err := io.CopyBuffer(hash, io.NewSectionReader(file, 0, limit+1), make([]byte, 32*1024))
	return n, hex.EncodeToString(hash.Sum(nil)), err
}

type inputDirectoryWitness struct {
	path string
	name string
	info fs.FileInfo
	file *os.File
	id   string
	mode fs.FileMode
}
type inputRootWitness struct{ directories []inputDirectoryWitness }

func (w *inputRootWitness) close() error {
	var err error
	for _, d := range w.directories {
		err = errors.Join(err, d.file.Close())
	}
	w.directories = nil
	return err
}

func (s *Store) prepareInputRoot() error {
	s.inputLifetime.Lock()
	defer s.inputLifetime.Unlock()
	if s.inputClosed {
		return errors.New("selected input store is closed")
	}
	if s.inputRoot != nil {
		return nil
	}
	rootID, err := removalDirectoryID(s.root)
	if err != nil {
		return err
	}
	w := &inputRootWitness{}
	for current := s.path; ; current = filepath.Dir(current) {
		file, err := openInputNamedDirectory(current)
		if err != nil {
			w.close()
			return err
		}
		id, err := publicationHandleID(file)
		info, statErr := file.Stat()
		if err != nil || statErr != nil || !info.IsDir() || redirected(info) || len(w.directories) == 0 && id != rootID {
			file.Close()
			w.close()
			return errors.Join(ErrChanged, err, statErr)
		}
		w.directories = append(w.directories, inputDirectoryWitness{path: current, name: filepath.Base(current), info: info, file: file, id: id, mode: info.Mode()})
		if filepath.Dir(current) == current {
			break
		}
	}
	s.inputRoot = w
	if err := s.checkInputRoot(); err != nil {
		w.close()
		s.inputRoot = nil
		return err
	}
	return nil
}

// Caller holds inputLifetime at least for reading, preventing native handle
// reuse through Store.Close while a version checks its borrowed root.
func (s *Store) checkInputRoot() error {
	if s.inputClosed || s.inputRoot == nil {
		return errors.New("selected input store is closed or unselected")
	}
	rootID, err := removalDirectoryID(s.root)
	if err != nil || rootID != s.inputRoot.directories[0].id {
		return errors.Join(ErrChanged, err)
	}
	if checked, err := checkInputDirectoryEdges(s.inputRoot.directories); checked {
		return err
	}
	for _, d := range s.inputRoot.directories {
		current, err := openInputNamedDirectory(d.path)
		if err != nil {
			return errors.Join(ErrChanged, err)
		}
		id, idErr := publicationHandleID(current)
		info, statErr := current.Stat()
		current.Close()
		if idErr != nil || statErr != nil || id != d.id || !info.IsDir() || redirected(info) || info.Mode() != d.mode {
			return errors.Join(ErrChanged, idErr, statErr)
		}
	}
	return nil
}

type inputParent struct {
	root *os.Root
	id   string
	name string
}
type selectionNamespace struct {
	store   *Store
	path    string
	parents []inputParent
}

type inputVersionState struct {
	mu sync.Mutex
	selectionNamespace
	limit   int64
	input   *retainedInput
	closed  bool
	pins    int
	cleaned bool
}

// InputVersion is a present-only live selection, not a serializable proof.
// Copies alias the same sole resource owner. Close and Check are serialized.
// Close immediately revokes new use; an active typed writer pin delays native
// resource release until that operation exits, without blocking its authorizer.
type InputVersion struct{ state *inputVersionState }

func (s *Store) SelectInput(ctx context.Context, path string, limit int64, purpose InputPurpose) ([]byte, *InputVersion, error) {
	return s.selectInput(ctx, path, limit, purpose, true)
}

// SelectInputDigest retains the same live selection as SelectInput and
// records its size and digest without allocating a copy of the file.
func (s *Store) SelectInputDigest(ctx context.Context, path string, limit int64, purpose InputPurpose) (*InputVersion, error) {
	_, version, err := s.selectInput(ctx, path, limit, purpose, false)
	return version, err
}

func (s *Store) selectInput(ctx context.Context, path string, limit int64, purpose InputPurpose, capture bool) (gateReturned0 []byte, gateReturned1 *InputVersion, gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if purpose != InputAuthored && purpose != InputPrivateState || limit <= 0 || limit > 64*1024*1024 {
		return nil, nil, errors.New("invalid selected input purpose or bound")
	}
	parts, err := components(path)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := s.prepareInputRoot(); err != nil {
		return nil, nil, err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := s.checkInputRoot(); err != nil {
		return nil, nil, err
	}
	state := &inputVersionState{selectionNamespace: selectionNamespace{store: s, path: path}, limit: limit}
	version := &InputVersion{state: state}
	fail := func(cause error) ([]byte, *InputVersion, error) {
		return nil, nil, mergeCompletion(cause, version.Close())
	}
	parent, err := state.openParents(parts[:len(parts)-1])
	if err != nil {
		return fail(err)
	}
	name := parts[len(parts)-1]
	release, err := s.inputGateOutsideLocks(ctx, parent,
		func(p *os.Root) (func() error, error) { return fixedReadGateContext(ctx, p, name) },
		s.inputLifetime.RUnlock, s.inputLifetime.RLock)
	if err != nil {
		return fail(err)
	}
	defer func() {
		gateErr := release()
		gateReturnedError = mergeCompletion(gateReturnedError, gateErr)
		if gateErr != nil {
			gateReturned0 = nil
			if gateReturned1 != nil {
				gateReturnedError = mergeCompletion(gateReturnedError, gateReturned1.Close())
				gateReturned1 = nil
			}
		}
	}()

	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	raw, selected, err := selectRetainedInputVersion(ctx, parent, name, limit, purpose, nil, nil, nil, s.inputSharing, capture)
	if err != nil {
		return fail(err)
	}
	state.input = selected
	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	if err := publicationReadContextError(ctx); err != nil {
		return fail(err)
	}
	return raw, version, nil
}

func (s *selectionNamespace) openParents(names []string) (*os.Root, error) {
	parent := s.store.root
	for _, name := range names {
		next, err := s.store.openInputDirectory(parent, name)
		if err != nil {
			return nil, err
		}
		id, err := removalDirectoryID(next)
		if err != nil {
			next.Close()
			return nil, err
		}
		s.parents = append(s.parents, inputParent{next, id, name})
		parent = next
	}
	return parent, nil
}

func (s *selectionNamespace) checkParents() error {
	if err := s.store.checkInputRoot(); err != nil {
		return err
	}
	parent := s.store.root
	for _, selected := range s.parents {
		current, err := s.store.openInputDirectory(parent, selected.name)
		if err != nil {
			return errors.Join(ErrChanged, err)
		}
		id, idErr := removalDirectoryID(current)
		current.Close()
		if idErr != nil || id != selected.id {
			return errors.Join(ErrChanged, idErr)
		}
		parent = selected.root
	}
	return nil
}

func (v *InputVersion) Check(ctx context.Context, store *Store, path string) error {
	return v.checkWithFile(ctx, store, path, nil)
}

func (v *InputVersion) checkWithFile(ctx context.Context, store *Store, path string, file *os.File) (gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if v == nil || v.state == nil {
		return errors.New("selected input version is missing")
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || store != s.store || path != s.path {
		return errors.New("selected input is closed or belongs to another store/path")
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
	_, name := splitRelative(path)
	originalID := s.input.id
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

	if s.closed {
		return errors.New("selected input is closed")
	}
	if err := s.checkParents(); err != nil {
		return err
	}
	if err := s.input.checkWithFile(ctx, parent, name, s.limit, file); err != nil {
		return err
	}
	if err := s.checkParents(); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}

func (v *InputVersion) Close() error {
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
	if s.pins > 0 {
		return nil // An active typed operation retains resources until its exit.
	}
	return s.closeInputResources()
}

func (s *inputVersionState) closeInputResources() error {
	if s.cleaned {
		return nil
	}
	s.cleaned = true
	return errors.Join(s.input.Close(), s.closeParents())
}

func (s *selectionNamespace) closeParents() error {
	var err error
	for i := len(s.parents) - 1; i >= 0; i-- {
		err = errors.Join(err, s.parents[i].root.Close())
	}
	s.parents = nil
	return err
}

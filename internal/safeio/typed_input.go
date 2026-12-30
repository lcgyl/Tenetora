package safeio

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
)

// inputPin keeps the original live selection through an operation without
// holding its mutex across an external publication authorizer.
type inputPin struct{ state *inputVersionState }

// InputFacts are the sealed bytes/native metadata observed at selection.
// They cannot construct a version or authorize a fresh read or mutation.
type InputFacts struct {
	NativeID string
	Mode     fs.FileMode
	Size     int64
	SHA256   string
}

func (v *InputVersion) Facts() (InputFacts, error) {
	if v == nil || v.state == nil {
		return InputFacts{}, errors.New("selected input version is missing")
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.inputLifetime.RLock()
	defer s.store.inputLifetime.RUnlock()
	if s.closed || s.store.inputClosed || s.input == nil {
		return InputFacts{}, errors.New("selected input or its store is closed")
	}
	return InputFacts{NativeID: s.input.id, Mode: s.input.info.Mode(), Size: s.input.size, SHA256: s.input.sha}, nil
}

func (v *InputVersion) pin(store *Store, path string, limit int64) (*inputPin, error) {
	if v == nil || v.state == nil {
		return nil, errors.New("typed operation requires a selected input")
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.input == nil || s.store != store || s.path != path || limit != s.limit {
		return nil, errors.New("typed input is closed or belongs to another store/path/bound")
	}
	s.pins++
	return &inputPin{state: s}, nil
}

func (p *inputPin) release() error {
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pins--
	if s.closed && s.pins == 0 {
		return s.closeInputResources()
	}
	return nil
}

func (p *inputPin) expected(sha string, mode fs.FileMode) error {
	return p.prepareMutation(sha, mode, mode)
}

func (p *inputPin) prepareMutation(sha string, expected, target fs.FileMode) error {
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || sha != s.input.sha {
		return ErrChanged
	}
	return platformMutationProfile(s.input, expected, target)
}

// parent/name may denote the original public entry or the transaction's
// captured previous slot. Only the selected root/parent namespace is checked;
// captured validation does not pretend the moved public leaf still exists.
func (p *inputPin) checkAt(ctx context.Context, parent *os.Root, name string) error {
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("typed input closed during operation")
	}
	s.store.inputLifetime.RLock()
	defer s.store.inputLifetime.RUnlock()
	if err := s.checkParents(); err != nil {
		return err
	}
	if err := s.input.check(ctx, parent, name, s.limit); err != nil {
		return err
	}
	return s.checkParents()
}

// The transaction's own retained snapshot must be selected under the same
// original native identity/profile before it reads any current named bytes.
func (p *inputPin) selectFixedInput(ctx context.Context, parent *os.Root, name string, beforeOpen func() error, beforeRead func() error) (*fixedInput, error) {
	return p.selectFixedInputProfile(ctx, parent, name, beforeOpen, nil, beforeRead)
}

func (p *inputPin) selectFixedInputProfile(ctx context.Context, parent *os.Root, name string, beforeOpen, afterProfile, beforeRead func() error) (*fixedInput, error) {
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("typed input closed during transaction selection")
	}
	s.store.inputLifetime.RLock()
	defer s.store.inputLifetime.RUnlock()
	if err := s.checkParents(); err != nil {
		return nil, err
	}
	if err := s.input.check(ctx, parent, name, s.limit); err != nil {
		return nil, err
	}
	if beforeOpen != nil {
		if err := beforeOpen(); err != nil {
			return nil, err
		}
	}
	var readerProfile nativeInputProfile
	matchOriginal := func(file *os.File) error {
		id, err := publicationHandleID(file)
		if err != nil || id != s.input.id {
			return errors.Join(ErrChanged, err)
		}
		if s.input.nativeProfile != nil {
			info, err := file.Stat()
			if err != nil {
				return err
			}
			reader := &retainedInput{retainedObject: &retainedObject{file: file, info: info, id: id}, purpose: s.input.purpose, privateOwned: s.input.privateOwned}
			_, _, err = platformReadVersionProfile(reader, s.input.profileMode, inputProfileSeal(s.input), true)
			readerProfile = reader.nativeProfile
			if err != nil {
				return err
			}
			if afterProfile != nil {
				return afterProfile()
			}
		}
		return nil
	}
	readFence := func() error {
		if err := s.checkParents(); err != nil {
			return err
		}
		if readerProfile != nil {
			if err := readerProfile.Check(); err != nil {
				return err
			}
		}
		if beforeRead != nil {
			if err := beforeRead(); err != nil {
				return err
			}
		}
		if readerProfile != nil {
			if err := readerProfile.Check(); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	_, selected, err := selectRetainedInputChecked(ctx, parent, name, s.limit, s.input.purpose, s.input.privateOwned, matchOriginal, readFence)
	if err != nil {
		if readerProfile != nil {
			err = errors.Join(err, readerProfile.Close())
		}
		return nil, err
	}
	selected.nativeProfile, selected.profileMode = readerProfile, s.input.profileMode
	if selected.id != s.input.id || selected.sha != s.input.sha || selected.info.Mode() != s.input.info.Mode() {
		selected.Close()
		return nil, ErrChanged
	}
	if readerProfile != nil {
		if err := readerProfile.Check(); err != nil {
			selected.Close()
			return nil, err
		}
	}
	if err := s.checkParents(); err != nil {
		selected.Close()
		return nil, err
	}
	mode, err := fileVersionMode(selected)
	if err != nil {
		selected.Close()
		return nil, err
	}
	return &fixedInput{fixedVersion{ID: selected.id, SHA: selected.sha, Mode: mode, NativeProfile: inputProfileSeal(selected)}, selected}, nil
}

// ReadInput performs a real bounded read of the original selected handle and
// checks its bytes, native identity, purpose and live namespace before return.
func (s *Store) ReadInput(ctx context.Context, path string, limit int64, version *InputVersion) (raw []byte, returned error) {
	defer func() {
		if returned != nil {
			raw = nil
		}
	}()
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pin, err := version.pin(s, path, limit)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, pin.release()) }()
	state := pin.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return nil, errors.New("typed input is closed")
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err := state.checkParents(); err != nil {
		return nil, err
	}
	parent := s.root
	if len(state.parents) > 0 {
		parent = state.parents[len(state.parents)-1].root
	}
	_, name := splitRelative(path)
	originalID := state.input.id
	release, err := s.inputGateOutsideLocks(ctx, parent,
		func(p *os.Root) (func() error, error) { return fixedReadGateIdentity(ctx, p, name, originalID) },
		func() { s.inputLifetime.RUnlock(); state.mu.Unlock() },
		func() { state.mu.Lock(); s.inputLifetime.RLock() })
	if err != nil {
		return nil, err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	if state.closed {
		return nil, errors.New("typed input is closed")
	}
	if err := state.checkParents(); err != nil {
		return nil, err
	}
	if err := state.input.check(ctx, parent, name, limit); err != nil {
		return nil, err
	}
	raw, err = io.ReadAll(io.NewSectionReader(state.input.file, 0, limit+1))
	if err != nil || int64(len(raw)) != state.input.size || contentDigest(raw) != state.input.sha {
		return nil, errors.Join(ErrChanged, err)
	}
	if err := state.input.check(ctx, parent, name, limit); err != nil {
		return nil, err
	}
	if err := state.checkParents(); err != nil {
		return nil, err
	}
	if err := publicationReadContextError(ctx); err != nil {
		return nil, err
	}
	return raw, nil
}

// ReplaceInput is the typed successor to the temporary FileInfo-based entry.
// It preserves the caller's expected digest/mode and the existing transaction.
func (s *Store) ReplaceInput(ctx context.Context, path, expected string, expectedMode fs.FileMode, version *InputVersion, content []byte, mode fs.FileMode, limit int64, authorizers ...func(PublicationProof) error) (returned error) {
	return s.replaceInputFenced(ctx, path, expected, expectedMode, version, content, mode, limit, nil, authorizers...)
}

func (s *Store) replaceInputFenced(ctx context.Context, path, expected string, expectedMode fs.FileMode, version *InputVersion, content []byte, mode fs.FileMode, limit int64, pureCheck func(context.Context) error, authorizers ...func(PublicationProof) error) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !removalDigest.MatchString(expected) || expectedMode & ^fs.FileMode(0777) != 0 || mode & ^fs.FileMode(0777) != 0 || len(authorizers) > 1 || len(content) > 64*1024*1024 {
		return errors.New("invalid typed input replacement")
	}
	pin, err := version.pin(s, path, limit)
	if err != nil {
		return err
	}
	defer func() {
		releaseErr := pin.release()
		if releaseErr == nil {
			return
		}
		if returned == nil {
			// A successful replacement has already observed its real durable
			// terminal. Releasing its input cannot undo that publication fact.
			returned = &FixedError{FixedOutcome{Status: "committed-input-cleanup-unconfirmed", Target: path, Published: true, Committed: true, Durable: true}, releaseErr}
			return
		}
		// Joining preserves an existing FixedError/known terminal outcome.
		returned = errors.Join(returned, releaseErr)
	}()
	if err := pin.prepareMutation(expected, expectedMode, mode); err != nil {
		return err
	}
	check := func(parent *os.Root, name string) error { return pin.checkAt(ctx, parent, name) }
	var authorize func(PublicationProof) error
	if len(authorizers) == 1 {
		authorize = authorizers[0]
	}
	selectOriginal := func(parent *os.Root, name string) (*fixedInput, error) {
		return pin.selectFixedInput(ctx, parent, name, nil, nil)
	}
	return s.writeModeFencedInputContext(ctx, path, content, nil, false, check, mode, authorize, true, check, true, selectOriginal, pureCheck)
}

// AnchorInput retains only the live selected inode under its expected digest
// and mode. The old FileInfo entry remains temporary until callers migrate.
func (s *Store) AnchorInput(ctx context.Context, path, expected string, mode fs.FileMode, version *InputVersion) (proof PublicationProof, returned error) {
	return s.anchorInput(ctx, path, expected, mode, version, nil, nil)
}

// EnsureJournaledInputAnchor records the exact anchor name and identity before
// creating it. A retry uses that same proof and validates any existing anchor
// against the retained input.
func (s *Store) EnsureJournaledInputAnchor(ctx context.Context, path, expected string, mode fs.FileMode, version *InputVersion, prior *PublicationProof, authorize func(PublicationProof) error) (PublicationProof, error) {
	if prior == nil && authorize == nil {
		return PublicationProof{}, errors.New("recoverable input anchor requires authorization")
	}
	return s.anchorInput(ctx, path, expected, mode, version, prior, authorize)
}

func (s *Store) anchorInput(ctx context.Context, path, expected string, mode fs.FileMode, version *InputVersion, prior *PublicationProof, authorize func(PublicationProof) error) (proof PublicationProof, returned error) {
	if err := ctx.Err(); err != nil {
		return proof, err
	}
	if version == nil || version.state == nil || !removalDigest.MatchString(expected) || mode & ^fs.FileMode(0777) != 0 {
		return proof, errors.New("invalid typed retained input")
	}
	pin, err := version.pin(s, path, version.state.limit)
	if err != nil {
		return proof, err
	}
	defer func() { returned = errors.Join(returned, pin.release()) }()
	if err := pin.expected(expected, mode); err != nil {
		return proof, err
	}
	return s.anchorExistingInput(ctx, path, expected, mode, nil, pin, prior, authorize)
}

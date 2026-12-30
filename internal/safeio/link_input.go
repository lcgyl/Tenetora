package safeio

import (
	"context"
	"errors"
	"os"
	"sync"
)

type nativeLinkInput interface {
	id() string
	target() string
	check(context.Context, *os.Root, string) error
	close() error
}

type linkInputState struct {
	mu sync.Mutex
	selectionNamespace
	link     nativeLinkInput
	closed   bool
	closeErr error
}

// LinkInputVersion retains an observed link itself. It cannot authorize
// following, replacing, removing or executing the link or its target.
// Copies share one Close owner; serialized facts cannot reconstruct it.
type LinkInputVersion struct{ state *linkInputState }

func (s *Store) SelectLinkInput(ctx context.Context, path string) (target string, version *LinkInputVersion, returned error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	parts, err := components(path)
	if err != nil {
		return "", nil, err
	}
	if err = ctx.Err(); err != nil {
		return "", nil, err
	}
	if err = s.prepareInputRoot(); err != nil {
		return "", nil, err
	}
	s.inputLifetime.RLock()
	defer s.inputLifetime.RUnlock()
	if err = s.checkInputRoot(); err != nil {
		return "", nil, err
	}
	state := &linkInputState{selectionNamespace: selectionNamespace{store: s, path: path}}
	selected := &LinkInputVersion{state: state}
	fail := func(cause error) (string, *LinkInputVersion, error) {
		return "", nil, mergeCompletion(cause, selected.Close())
	}
	parent, err := state.openParents(parts[:len(parts)-1])
	if err != nil {
		return fail(err)
	}
	name := parts[len(parts)-1]
	release, err := s.inputGateOutsideLocks(ctx, parent, func(p *os.Root) (func() error, error) { return fixedReadGateContext(ctx, p, name) }, s.inputLifetime.RUnlock, s.inputLifetime.RLock)
	if err != nil {
		return fail(err)
	}
	defer func() {
		gateErr := release()
		returned = mergeCompletion(returned, gateErr)
		if gateErr != nil {
			target = ""
			if version != nil {
				returned = mergeCompletion(returned, version.Close())
				version = nil
			}
		}
	}()
	if err = state.checkParents(); err != nil {
		return fail(err)
	}
	state.link, err = selectNativeLinkInput(ctx, parent, name)
	if err != nil {
		return fail(err)
	}
	if state.link == nil {
		return fail(ErrChanged)
	}
	if err = publicationReadIdentity(ctx, parent, name, state.link.id()); err != nil {
		return fail(err)
	}
	if err = state.link.check(ctx, parent, name); err != nil {
		return fail(err)
	}
	if err = state.checkParents(); err != nil {
		return fail(err)
	}
	if err = publicationReadContextError(ctx); err != nil {
		return fail(err)
	}
	return state.link.target(), selected, nil
}

func (v *LinkInputVersion) Check(ctx context.Context, store *Store, path string) (returned error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if v == nil || v.state == nil {
		return errors.New("selected link input is missing")
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.link == nil || store != s.store || path != s.path {
		return mergeCompletion(ErrChanged, s.closeErr)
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
	if len(s.parents) != 0 {
		parent = s.parents[len(s.parents)-1].root
	}
	_, name := splitRelative(path)
	originalID := s.link.id()
	release, err := store.inputGateOutsideLocks(ctx, parent, func(p *os.Root) (func() error, error) { return fixedReadGateIdentity(ctx, p, name, originalID) }, func() { store.inputLifetime.RUnlock(); s.mu.Unlock() }, func() { s.mu.Lock(); store.inputLifetime.RLock() })
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, release()) }()
	if s.closed || s.link == nil {
		return mergeCompletion(ErrChanged, s.closeErr)
	}
	if err = s.checkParents(); err != nil {
		return err
	}
	if err = s.link.check(ctx, parent, name); err != nil {
		return err
	}
	if err = s.checkParents(); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}

func (v *LinkInputVersion) Close() error {
	if v == nil || v.state == nil {
		return nil
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	var err error
	if s.link != nil {
		err = s.link.close()
		s.link = nil
	}
	s.closeErr = mergeCompletion(err, s.closeParents())
	return s.closeErr
}

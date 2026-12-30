package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// SelectPublicationInput selects the exact anchored version, including its
// native access seal, before reading bytes. It grants no mutation authority;
// callers must retain Check around use and explicitly authorize a typed write.
func (s *Store) SelectPublicationInput(ctx context.Context, proof PublicationProof, relative string, limit int64) ([]byte, *InputVersion, error) {
	return s.selectPublicationInput(ctx, proof, relative, limit, false, fixedReadGateContext)
}

// SelectPublicationAnchorInput selects only the exact issued anchor while its
// public target may be pending or changed. It checks the anchor's own gate,
// parent/full native ID, bytes and sealed profile. It neither recovers the
// target nor mutates/creates an anchor, and grants no publication authority.
func (s *Store) SelectPublicationAnchorInput(ctx context.Context, proof PublicationProof, limit int64) ([]byte, *InputVersion, error) {
	return s.selectPublicationInput(ctx, proof, proof.Anchor, limit, true, fixedReadGateContext)
}

type publicationInputGate func(context.Context, *os.Root, string) (func() error, error)

func (s *Store) selectPublicationInput(ctx context.Context, proof PublicationProof, relative string, limit int64, anchorOnly bool, gate publicationInputGate) (returnedRaw []byte, returnedVersion *InputVersion, returned error) {
	ctx, end := publicationReadContext(ctx)
	defer end()
	if err := validatePublication(proof, s); err != nil {
		return nil, nil, err
	}
	if limit <= 0 || limit > 64*1024*1024 {
		return nil, nil, errors.New("invalid publication input bound")
	}
	parts, err := components(relative)
	if err != nil {
		return nil, nil, err
	}
	if anchorOnly && relative != proof.Anchor {
		return nil, nil, ErrChanged
	}
	proofParent, publicName, err := s.parent(proof.Path, false)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		returned = mergeCompletion(returned, proofParent.Close())
		if returned != nil && returnedVersion != nil {
			returned = errors.Join(returned, returnedVersion.Close())
			returnedVersion, returnedRaw = nil, nil
		}
	}()
	protectedName := publicName
	if anchorOnly {
		_, protectedName = splitRelative(proof.Anchor)
	}
	// The initial public/anchor policy check is outside the retained input gate.
	release, err := gate(ctx, proofParent, protectedName)
	if err != nil {
		return nil, nil, err
	}
	err = s.checkPublicationFileUngated(ctx, proof, relative)
	err = mergeCompletion(err, release())
	if err != nil {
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
	state := &inputVersionState{selectionNamespace: selectionNamespace{store: s, path: relative}, limit: limit}
	version := &InputVersion{state: state}
	fail := func(err error) ([]byte, *InputVersion, error) { return nil, nil, mergeCompletion(err, version.Close()) }
	parent, err := state.openParents(parts[:len(parts)-1])
	if err != nil {
		return fail(err)
	}
	name := parts[len(parts)-1]
	parentID, err := removalDirectoryID(parent)
	if err != nil {
		return fail(err)
	}
	proofParentID, err := removalDirectoryID(proofParent)
	if err != nil || proofParentID != proof.ParentID {
		return fail(errors.Join(ErrChanged, err))
	}
	// Windows uses one non-reentrant native mutex per full parent identity even
	// for readers. Acquire a shared parent once. Different captured-location
	// parents retain both gates in stable identity order, never an inverse pair.
	var releases []func() error
	acquire := func(p *os.Root, n string) error {
		r, e := s.inputGateOutsideLocks(ctx, p,
			func(pinned *os.Root) (func() error, error) { return gate(ctx, pinned, n) },
			s.inputLifetime.RUnlock, s.inputLifetime.RLock)
		if e == nil {
			releases = append(releases, r)
		}
		return e
	}
	defer func() {
		for n := len(releases) - 1; n >= 0; n-- {
			returned = mergeCompletion(returned, releases[n]())
		}
		if returned != nil && returnedVersion != nil {
			returned = errors.Join(returned, returnedVersion.Close())
			returnedRaw, returnedVersion = nil, nil
		}
	}()
	if parentID == proofParentID {
		if err := acquire(parent, name); err != nil {
			return fail(err)
		}
	} else if parentID < proofParentID {
		if err := acquire(parent, name); err != nil {
			return fail(err)
		}
		if err := acquire(proofParent, protectedName); err != nil {
			return fail(err)
		}
	} else {
		if err := acquire(proofParent, protectedName); err != nil {
			return fail(err)
		}
		if err := acquire(parent, name); err != nil {
			return fail(err)
		}
	}
	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	fence := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, item := range []struct {
			parent *os.Root
			name   string
		}{{parent, name}, {proofParent, protectedName}} {
			if err := fixedGuard(item.parent, item.name); err != nil {
				return &FixedError{FixedOutcome{Status: "pending", Target: item.name, RecoveryPath: fixedMarker(item.name), RecoveryRequired: true}, err}
			}
		}
		return s.checkPublicationFileUngated(ctx, proof, relative)
	}
	if err := fence(); err != nil {
		return fail(err)
	}
	raw, selected, err := selectExpectedFileVersion(ctx, parent, name, limit, publicationVersion(proof))
	if err != nil {
		return fail(err)
	}
	state.input = selected.retainedInput
	if selected.version != publicationVersion(proof) {
		return fail(ErrChanged)
	}
	if err := state.input.check(ctx, parent, name, limit); err != nil {
		return fail(err)
	}
	if err := state.checkParents(); err != nil {
		return fail(err)
	}
	// No second native gate acquisition: all final checks use the original
	// parents already held above, preserving normal versus anchor-only policy.
	if err := fence(); err != nil {
		return fail(err)
	}
	if err := publicationReadContextError(ctx); err != nil {
		return fail(err)
	}
	return raw, version, nil
}

// ConfirmPublicationDurable flushes only the exact issued publication and its
// pinned parent chain. The proof seal, full native ID and original handle are
// authority; the displayed mode is only the already-recorded business tag.
func (s *Store) ConfirmPublicationDurable(ctx context.Context, proof PublicationProof, limit int64) (returned error) {
	if err := validatePublication(proof, s); err != nil {
		return err
	}
	if limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid publication durability bound")
	}
	op := privatePublicationOperation
	if proof.NativeProfile != "" {
		op = authoredReplacementOperation
	}
	if err := operationSupported(ctx, op, fs.FileMode(proof.Mode)); err != nil {
		return err
	}
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	if err := fixedGuard(parent, name); err != nil {
		return err
	}
	if err := s.checkPublicationUngated(ctx, proof); err != nil {
		return err
	}
	_, held, err := selectExpectedFileVersion(ctx, parent, name, limit, publicationVersion(proof))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, held.Close()) }()
	if held.version != publicationVersion(proof) {
		return ErrChanged
	}
	type directory struct {
		relative string
		root     *os.Root
		version  directoryVersion
	}
	var dirs []directory
	defer func() {
		for _, d := range dirs {
			returned = errors.Join(returned, d.root.Close())
		}
	}()
	parts, err := components(proof.Path)
	if err != nil {
		return err
	}
	open := func(relative string) (*os.Root, error) {
		if relative == "" {
			return s.root.OpenRoot(".")
		}
		r, _, err := s.parent(relative+"/durability-placeholder", false)
		return r, err
	}
	for i := range parts {
		relative := strings.Join(parts[:i], "/")
		r, err := open(relative)
		if err != nil {
			return err
		}
		v, err := selectDirectoryVersion(r)
		if err != nil {
			r.Close()
			return err
		}
		dirs = append(dirs, directory{relative, r, v})
	}
	var flushGuard func() error
	fence := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fixedGuard(parent, name); err != nil {
			return err
		}
		if err := s.checkPublicationUngated(ctx, proof); err != nil {
			return err
		}
		if err := held.check(ctx, parent, name, limit); err != nil {
			return err
		}
		for _, d := range dirs {
			if err := d.version.check(d.root); err != nil {
				return err
			}
			live, err := open(d.relative)
			if err != nil {
				return err
			}
			if err := errors.Join(d.version.check(live), live.Close()); err != nil {
				return err
			}
		}
		if flushGuard != nil {
			return flushGuard()
		}
		return nil
	}
	if err := fence(); err != nil {
		return err
	}
	var releaseFlush func() error
	flushGuard, releaseFlush, err = syncPublicationVersion(ctx, held, fence)
	if err != nil {
		return err
	}
	if releaseFlush != nil {
		defer func() { returned = errors.Join(returned, releaseFlush()) }()
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := fence(); err != nil {
			return err
		}
		if err := syncDirectory(dirs[i].root); err != nil {
			return err
		}
	}
	return fence()
}

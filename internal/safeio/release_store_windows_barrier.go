//go:build windows

package safeio

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
)

// WindowsReleaseStoreReleaseProof carries only the existing native runtime
// file-barrier facts. Its fields are private: checksums/readers cannot construct
// a proof or replace a missing actual FlushFileBuffers operation.
type WindowsReleaseStoreReleaseProof struct {
	barrier         windowsStoreReleaseBarrier
	rootID          string
	preparedCreated bool
}

func (p *WindowsReleaseStoreReleaseProof) PreparedCreated() bool {
	return p != nil && p.preparedCreated
}

func windowsStoreObservedRelease(ctx context.Context, tree *windowsRuntimeTree, id string, binary, manifest *windowsRuntimeNode) (windowsStoreReleaseBarrier, error) {
	if err := tree.check(ctx); err != nil {
		return windowsStoreReleaseBarrier{}, err
	}
	result := windowsStoreReleaseBarrier{ReleaseID: id}
	for n, node := range []*windowsRuntimeNode{binary, manifest} {
		state, err := windowsRuntimePreparedNode(node)
		if err != nil || node.durable == nil || state != *node.durable {
			return result, errors.Join(ErrChanged, err)
		}
		if n == 0 {
			state.Path = "releases/" + id + "/bin/tenetora.exe"
			result.Binary = state
		} else {
			state.Path = "releases/" + id + "/manifest.json"
			result.Manifest = state
		}
	}
	return result, nil
}

// ConfirmWindowsStoreV2 reuses the exact v2 runtime-prepared/native-version
// protocol before conversion. It never infers a barrier from static Inspect.
func (s *Store) ConfirmWindowsStoreV2(ctx context.Context, name string, image PrivateRuntimeImage) (*WindowsReleaseStoreReleaseProof, error) {
	return s.confirmWindowsStoreV2(ctx, name, image, nil)
}

type windowsV2CopyResume struct {
	store *Store
	image WindowsReleaseStoreImage
	proof WindowsImmutableReleaseProof
}

func (r *windowsV2CopyResume) check(ctx context.Context) error {
	return r.store.CheckWindowsImmutableReleasePrefix(ctx, r.image, r.proof)
}
func (s *Store) ConfirmWindowsStoreV2WithCheckpoint(ctx context.Context, name string, image PrivateRuntimeImage, original *Store, desired WindowsReleaseStoreImage, p WindowsImmutableReleaseProof) (*WindowsReleaseStoreReleaseProof, error) {
	if original == nil {
		return nil, ErrChanged
	}
	p = windowsImmutableProofCopy(p)
	var err error
	desired, err = windowsImmutableReleaseImage(desired)
	if err != nil || image.ReleaseID == p.ReleaseID {
		return nil, errors.Join(ErrChanged, err)
	}
	r := &windowsV2CopyResume{original, desired, p}
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	return s.confirmWindowsStoreV2(ctx, name, image, r)
}
func (s *Store) confirmWindowsStoreV2(ctx context.Context, name string, image PrivateRuntimeImage, resume *windowsV2CopyResume) (proof *WindowsReleaseStoreReleaseProof, returned error) {
	a, owned := ctx.Value(windowsPreparedAuthorityKey{}).(WindowsPreparedAuthority)
	if owned {
		if a.Controller == nil || a.Previous == nil || a.Controller.before != a.Previous || a.Previous.session == nil || a.Previous.session.store != a.Controller.store || a.Controller.store.Path() != filepath.Join(s.Path(), name) {
			return nil, ErrChanged
		}
		if err := a.Controller.checkBeforePublicationBase(ctx, a.Before); err != nil {
			return nil, err
		}
	}
	sealed, err := sealPrivateRuntimeImage(image)
	if err != nil {
		return nil, err
	}
	parent, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return nil, err
	}
	tree := &windowsRuntimeTree{parent: parent, confirmation: true, confirmationResume: resume}
	created, issued := false, false
	defer func() {
		returned = errors.Join(returned, tree.close())
		if returned != nil {
			proof = nil
			if owned && (created || tree.uncertain) {
				returned = &WindowsPreparedError{Created: created, MaybeCreated: tree.uncertain, Issued: issued, Cause: returned}
			}
		}
	}()
	releaseGate, err := fixedGate(ctx, s.root, true)
	if err != nil {
		return nil, err
	}
	defer func() {
		if releaseGate != nil {
			returned = mergeCompletion(returned, releaseGate())
		}
	}()
	if err = tree.load(ctx, s.root, name, sealed, false); err != nil {
		return nil, err
	}
	if resume != nil && (len(tree.nodes) < 3 || tree.nodes[0].id.String() != resume.proof.HomeID || tree.nodes[2].id.String() != resume.proof.ParentID) {
		return nil, ErrChanged
	}
	missing := len(tree.nodes) == 9
	if owned && missing && (a.Before.Prepared.Present || a.Issue == nil) {
		return nil, ErrChanged
	}
	if owned && !missing {
		// An existing certificate must be the original Before object or the
		// original owner's recorded extension before its first writable open.
		releaseErr := releaseGate()
		releaseGate = nil
		if releaseErr != nil {
			return nil, releaseErr
		}
		id, security, readErr := preparedOwnerParent(s)
		var existing WindowsPreparedPublication
		if readErr == nil {
			slot, e := a.Controller.store.observePreparedSlot(ctx)
			if e != nil || !slot.Present {
				readErr = errors.Join(ErrChanged, e)
			} else {
				existing = WindowsPreparedPublication{windowsPreparedPublicationFormat, a.Controller.store.Fingerprint(), id, security, slot.Value}
			}
		}
		if readErr == nil {
			readErr = a.Verify(ctx, existing)
		}
		releaseGate, err = fixedGate(ctx, s.root, true)
		if err != nil {
			return nil, errors.Join(readErr, err)
		}
		post := errors.Join(tree.check(ctx), a.Controller.checkBeforePublicationBase(ctx, a.Before), a.Controller.store.CheckWindowsPreparedPublication(ctx, existing))
		if err := errors.Join(readErr, post); err != nil {
			return nil, err
		}
	}
	if err = tree.confirmPrepared(ctx, nil); err != nil {
		created = missing && len(tree.nodes) > 9
		return nil, err
	}
	created = missing && tree.preparedCreated
	if err = windowsSyncDirectory(s.root); err != nil {
		return nil, err
	}
	if owned {
		// The native domain, original Before, tree and prepared FD remain live.
		releaseErr := releaseGate()
		releaseGate = nil
		if releaseErr != nil {
			return nil, releaseErr
		}
		var value WindowsPreparedPublication
		var capability *WindowsPreparedProof
		var callbackErr error
		if created {
			capability, callbackErr = newWindowsPreparedProof(ctx, s, a, tree)
			if callbackErr == nil {
				value = capability.publication
				callbackErr = func() (err error) {
					defer capability.revoke()
					return a.Issue(ctx, capability)
				}()
				issued = callbackErr == nil
			}
		} else {
			id, security, e := preparedOwnerParent(s)
			if e != nil {
				callbackErr = e
			} else {
				slot, e := a.Controller.store.observePreparedSlot(ctx)
				if e != nil || !slot.Present {
					callbackErr = errors.Join(ErrChanged, e)
				} else {
					value = WindowsPreparedPublication{windowsPreparedPublicationFormat, a.Controller.store.Fingerprint(), id, security, slot.Value}
				}
			}
		}
		if callbackErr == nil {
			callbackErr = a.Verify(ctx, value)
		}
		releaseGate, err = fixedGate(ctx, s.root, true)
		if err != nil {
			return nil, errors.Join(callbackErr, err)
		}
		postErr := func() error {
			if capability != nil {
				actual, e := capability.snapshot(ctx)
				if e != nil || actual != value {
					return errors.Join(ErrChanged, e)
				}
			}
			return errors.Join(tree.check(ctx), a.Controller.checkBeforePublicationBase(ctx, a.Before), a.Controller.store.CheckWindowsPreparedPublication(ctx, value))
		}()
		if err := errors.Join(callbackErr, postErr); err != nil {
			return nil, err
		}
	}
	barrier, err := windowsStoreObservedRelease(ctx, tree, sealed.ReleaseID, tree.nodes[5], tree.nodes[6])
	if err != nil {
		return nil, err
	}
	return &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: tree.nodes[0].id.String(), preparedCreated: created}, nil
}
func (t *windowsStoreSession) checkReleaseBarrier(ctx context.Context, b windowsStoreReleaseBarrier) error {
	for _, expected := range []runtimePreparedNode{b.Binary, b.Manifest} {
		parent, leaf, err := t.parent(expected.Path)
		if err != nil {
			return err
		}
		file, err := windowsStoreRead(ctx, parent, leaf, 64*1024*1024)
		if err != nil {
			return err
		}
		t.track(file)
		reader, id, e := windowsRuntimeReadOnly(ctx, parent, leaf, true)
		if e != nil {
			return e
		}
		if id != file.id {
			return errors.Join(ErrChanged, reader.Close())
		}
		old := file.file
		file.file = reader
		if e = old.Close(); e != nil {
			return e
		}
		node := &windowsRuntimeNode{file: file.file, id: file.id, content: file.raw}
		actual, err := windowsRuntimePreparedNode(node)
		actual.Path = expected.Path
		if err != nil || actual != expected {
			return errors.Join(errors.New("immutable release file barrier no longer matches its original native version"), err)
		}
		if err = windowsStoreFinalSeal(ctx, file); err != nil {
			return err
		}
	}
	return nil
}
func (t *windowsStoreSession) releaseBarriers(ctx context.Context, image WindowsReleaseStoreImage) ([]windowsStoreReleaseBarrier, error) {
	barriers := []windowsStoreReleaseBarrier{}
	state, err := windowsStoreRead(ctx, t.state, "store.json", 262144)
	if err == nil {
		t.track(state)
		settled, e := decodeWindowsStoreSettlement(state.raw)
		if e != nil {
			return nil, e
		}
		if settled.Root != t.store.Fingerprint() || settled.RootID != t.rootID || settled.StateID != t.stateID {
			return nil, ErrChanged
		}
		barriers = append(barriers, settled.Releases...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, proof := range image.ReleaseProofs {
		if proof == nil || proof.rootID != t.rootID {
			return nil, ErrChanged
		}
		found := false
		for _, old := range barriers {
			if old.ReleaseID == proof.barrier.ReleaseID {
				if old != proof.barrier {
					return nil, ErrChanged
				}
				found = true
			}
		}
		if !found {
			barriers = append(barriers, proof.barrier)
		}
	}
	if len(barriers) == 0 || len(barriers) > 64 {
		return nil, ErrChanged
	}
	found := false
	for _, b := range barriers {
		if err := t.checkReleaseBarrier(ctx, b); err != nil {
			return nil, err
		}
		found = found || b.ReleaseID == image.ReleaseID
	}
	if !found {
		proof, err := t.store.confirmWindowsStoreRelease(ctx, image)
		if err != nil {
			return nil, err
		}
		barriers = append(barriers, proof.barrier)
	}
	return barriers, nil
}

// An authenticated complete orphan release may be reused only after real file
// and supported directory barriers on its selected originals. Static source
// verification alone cannot recreate a missing earlier barrier record.
func (s *Store) confirmWindowsStoreRelease(ctx context.Context, image WindowsReleaseStoreImage) (proof *WindowsReleaseStoreReleaseProof, returned error) {
	parent, name, err := s.parent("releases/"+image.ReleaseID, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		returned = errors.Join(returned, parent.Close())
		if returned != nil {
			proof = nil
		}
	}()
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, err
	}
	tree := &windowsRuntimeTree{parent: selected}
	defer func() {
		returned = errors.Join(returned, tree.close())
		if returned != nil {
			proof = nil
		}
	}()
	root, err := tree.add(ctx, parent, name, "", nil, true, false)
	if err != nil {
		return nil, err
	}
	bin, err := tree.add(ctx, root.root, "bin", "bin", nil, true, false)
	if err != nil {
		return nil, err
	}
	binary, err := tree.add(ctx, bin.root, "tenetora.exe", "bin/tenetora.exe", image.Binary, false, false)
	if err != nil {
		return nil, err
	}
	manifest, err := tree.add(ctx, root.root, "manifest.json", "manifest.json", image.Manifest, false, false)
	if err != nil {
		return nil, err
	}
	if err = tree.flush(ctx, nil, false); err != nil {
		return nil, err
	}
	barrier, err := windowsStoreObservedRelease(ctx, tree, image.ReleaseID, binary, manifest)
	if err != nil {
		return nil, err
	}
	rootID, err := windowsStoreDirectoryID(ctx, s.root)
	if err != nil {
		return nil, err
	}
	return &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: rootID}, nil
}

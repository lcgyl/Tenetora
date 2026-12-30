package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
)

// RemovePublishedWithAnchoredReceipt binds the original quarantine receipt
// before changing an issued publication. The owner records both proofs before
// authorizing the move. Windows carries the native receipt ID in the removal.
func (s *Store) RemovePublishedWithAnchoredReceipt(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof, PublicationProof) error, guard func() error) error {
	if authorize == nil {
		return errors.New("publication removal requires durable receipt authorization")
	}
	return s.removePublishedAnchored(ctx, publication, limit, authorize, guard)
}

// RecoverPublishedRemoval settles the original authorized quarantine and
// preserves a different receipt, even if the quarantine directory is gone.
func (s *Store) RecoverPublishedRemoval(ctx context.Context, proof RemovalProof, anchor PublicationProof, guard func() error) (returned error) {
	if nativeRemovalFields(proof) && anchor == (PublicationProof{}) {
		return s.RecoverRemovalProof(ctx, proof, guard)
	}
	_, selected, err := s.SelectPublicationAnchorInput(ctx, anchor, 32*1024)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.Close()) }()
	parent, _, err := s.parent(proof.PrivatePath, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	return s.RecoverRemovalAnchoredInput(ctx, proof, anchor, selected, parent, guard)
}

type removalReceiptRelocation struct {
	parent       *os.Root
	parentID     string
	quarantine   *os.Root
	quarantineID string
	sidecar      string
}

func (r *removalReceiptRelocation) checkParent(parent *os.Root, name string) error {
	if parent == nil {
		return ErrChanged
	}
	expected, id := r.parent, r.parentID
	if name == "receipt.json" {
		expected, id = r.quarantine, r.quarantineID
	} else if name != r.sidecar {
		return ErrChanged
	}
	if expected == nil {
		return ErrChanged
	}
	held, err := removalDirectoryID(expected)
	actual, e := removalDirectoryID(parent)
	if err != nil || e != nil || held != id || actual != id {
		return errors.Join(ErrChanged, err, e)
	}
	return nil
}

// AnchorRemovalReceipt retains the actual issued receipt outside its retiring
// quarantine. The owner must durably record this proof before authorizing move.
// The original parent is an actual domain-retained handle, never a raw ID.
func (s *Store) AnchorRemovalReceipt(ctx context.Context, proof RemovalProof, receipt *InputVersion, parent *os.Root) (out PublicationProof, returned error) {
	if err := ValidateRemovalProof(proof); err != nil {
		return out, err
	}
	if parent == nil || receipt == nil {
		return out, ErrChanged
	}
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return out, err
	}
	pin, err := receipt.pin(s, proof.PrivatePath+"/receipt.json", 32*1024)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, pin.release()) }()
	selected := &removalReceiptInput{pin: pin}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return out, err
	}
	parentPath, privateName := splitRelative(proof.PrivatePath)
	suffix := hex.EncodeToString(nonce[:])
	anchorName := ".tenetora-init-pub-" + suffix
	err = selected.use(ctx, func(original *retainedInput) error {
		parents := pin.state.parents
		if len(parents) == 0 || parents[len(parents)-1].id != proof.DirectoryID {
			return ErrChanged
		}
		parentID, e := removalDirectoryID(parent)
		if e != nil {
			return e
		}
		expectedParent := s.root
		if len(parents) > 1 {
			expectedParent = parents[len(parents)-2].root
		}
		expectedID, e := removalDirectoryID(expectedParent)
		if e != nil || expectedID != parentID {
			return errors.Join(ErrChanged, e)
		}
		quarantine := parents[len(parents)-1].root
		if err := original.check(ctx, quarantine, "receipt.json", 32*1024); err != nil {
			return err
		}
		generation, e := retainedFileGeneration(original.file)
		if e != nil {
			return e
		}
		out = PublicationProof{Format: "tenetora-go-publication-v1", Root: s.Fingerprint(), Path: relativeJoin(parentPath, privateName+".receipt.json"), Temporary: relativeJoin(parentPath, ".tenetora-write-"+suffix), Anchor: relativeJoin(parentPath, anchorName), ParentID: parentID, FileID: original.id, SHA: original.sha, Mode: 0600, Generation: generation}
		version := fixedVersion{ID: original.id, SHA: original.sha, Mode: 0600, NativeProfile: inputProfileSeal(original), Generation: generation}
		out.NativeProfile = version.NativeProfile
		if err := namespaceFileVersion(ctx, quarantine, parent, "receipt.json", anchorName, &fixedInput{version: version, retainedInput: original}, true); err != nil {
			return err
		}
		return syncDirectory(parent)
	})
	return out, err
}

// RecoverRemovalAnchoredInput resumes from a receipt anchor recorded in an
// authenticated producer journal. The actual anchor input and original parent
// remain live through every cleanup; an absent quarantine is never invented.
func (s *Store) RecoverRemovalAnchoredInput(ctx context.Context, proof RemovalProof, anchor PublicationProof, receipt *InputVersion, parent *os.Root, guards ...func() error) (returned error) {
	if err := ValidateRemovalProof(proof); err != nil {
		return err
	}
	if err := validatePublication(anchor, s); err != nil {
		return err
	}
	if receipt == nil || parent == nil || anchor.Path != proof.PrivatePath+".receipt.json" || len(guards) > 1 {
		return ErrChanged
	}
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != anchor.ParentID {
		return errors.Join(ErrChanged, err)
	}
	pin, err := receipt.pin(s, anchor.Anchor, 32*1024)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, pin.release()) }()
	_, sidecar := splitRelative(anchor.Path)
	relocation := &removalReceiptRelocation{parent: parent, parentID: parentID, quarantineID: proof.DirectoryID, sidecar: sidecar}
	selected := &removalReceiptInput{pin: pin, relocated: relocation}
	if err := selected.use(ctx, func(original *retainedInput) error {
		if original.id != anchor.FileID || original.sha != anchor.SHA {
			return ErrChanged
		}
		return nil
	}); err != nil {
		return err
	}
	quarantine, err := s.OpenDirectory(proof.PrivatePath)
	if err == nil {
		defer func() { returned = errors.Join(returned, quarantine.Close()) }()
		id, e := removalDirectoryID(quarantine)
		if e != nil || id != proof.DirectoryID {
			return errors.Join(ErrChanged, e)
		}
		relocation.quarantine = quarantine
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if nativeRemovalFields(proof) {
		if proof.ReceiptFileID != anchor.FileID || proof.ParentID != parentID {
			return ErrChanged
		}
		return s.recoverRemovalPlatform(ctx, proof, guards...)
	}
	return s.recoverRemovalPOSIXSelected(ctx, proof, selected, guards...)
}

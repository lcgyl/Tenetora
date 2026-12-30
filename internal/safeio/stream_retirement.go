package safeio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
)

// StreamRetirement is the exact file witness recorded by a maintenance
// journal. The bounded reader for ordinary metadata is not used for large logs.
type StreamRetirement struct {
	Root, Path, Captured, ParentID, NativeID, SHA256 string
	Size                                             int64
	Mode                                             fs.FileMode
}

func (s *Store) SelectStreamRetirement(ctx context.Context, original, slot string) (StreamRetirement, error) {
	if !publicationTemporary.MatchString(slot) {
		return StreamRetirement{}, ErrChanged
	}
	parent, leaf, err := s.parent(original, false)
	if err != nil {
		return StreamRetirement{}, err
	}
	defer parent.Close()
	metadata, err := s.SelectMetadata(ctx, original, MetadataPrivateOwned)
	if err != nil {
		return StreamRetirement{}, err
	}
	defer metadata.Close()
	facts, err := metadata.Facts()
	if err != nil || facts.Kind != "file" || !facts.OwnerVerified {
		return StreamRetirement{}, errors.Join(ErrChanged, err)
	}
	parentID, err := DirectoryIdentity(parent)
	if err != nil {
		return StreamRetirement{}, err
	}
	base, _ := splitRelative(original)
	result := StreamRetirement{Root: s.Fingerprint(), Path: original, Captured: relativeJoin(base, slot),
		ParentID: parentID, NativeID: facts.NativeID, Size: facts.Size, Mode: facts.Mode}
	file, hash, err := streamRetirementInput(ctx, parent, leaf, result)
	if err != nil {
		return StreamRetirement{}, err
	}
	result.SHA256 = hash
	if err := errors.Join(metadata.Check(ctx, s, original), file.Close()); err != nil {
		return StreamRetirement{}, err
	}
	return result, nil
}

func streamRetirementInput(ctx context.Context, parent *os.Root, leaf string, expected StreamRetirement) (*os.File, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	before, err := parent.Lstat(leaf)
	if err != nil {
		return nil, "", err
	}
	if !before.Mode().IsRegular() || redirected(before) {
		return nil, "", ErrChanged
	}
	file, err := openInputLeaf(parent, leaf, InputPrivateState)
	if err != nil {
		return nil, "", err
	}
	fail := func(cause error) (*os.File, string, error) { return nil, "", errors.Join(cause, file.Close()) }
	id, idErr := publicationHandleID(file)
	info, statErr := file.Stat()
	if idErr != nil || statErr != nil || id != expected.NativeID ||
		info.Size() != expected.Size || info.Mode() != expected.Mode || redirected(info) {
		return fail(errors.Join(ErrChanged, idErr, statErr))
	}
	hash := sha256.New()
	var total int64
	buffer := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		n, readErr := file.Read(buffer)
		if int64(n) > expected.Size-total {
			return fail(ErrChanged)
		}
		total += int64(n)
		_, _ = hash.Write(buffer[:n])
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fail(readErr)
		}
	}
	after, statErr := file.Stat()
	named, namedErr := publicationFileIDAt(parent, leaf, file)
	sum := hex.EncodeToString(hash.Sum(nil))
	if statErr != nil || namedErr != nil || named != expected.NativeID || total != expected.Size ||
		after.Mode() != expected.Mode || after.Size() != expected.Size || !after.ModTime().Equal(info.ModTime()) ||
		expected.SHA256 != "" && expected.SHA256 != sum {
		return fail(errors.Join(ErrChanged, statErr, namedErr))
	}
	return file, sum, nil
}

func (s *Store) CaptureStreamRetirement(ctx context.Context, proof StreamRetirement) error {
	return s.applyStreamRetirement(ctx, proof, false)
}

func (s *Store) DiscardStreamRetirement(ctx context.Context, proof StreamRetirement) error {
	return s.applyStreamRetirement(ctx, proof, true)
}

func (s *Store) applyStreamRetirement(ctx context.Context, proof StreamRetirement, discard bool) (returned error) {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	base, _ := splitRelative(proof.Path)
	capturedBase, slot := splitRelative(proof.Captured)
	if proof.Root != s.Fingerprint() || !nativeProofID(proof.NativeID) || !nativeProofID(proof.ParentID) ||
		!removalDigest.MatchString(proof.SHA256) || proof.Size < 0 || capturedBase != base || !publicationTemporary.MatchString(slot) {
		return ErrChanged
	}
	parent, leaf, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	id, err := DirectoryIdentity(parent)
	if err != nil || id != proof.ParentID {
		return errors.Join(ErrChanged, err)
	}
	if err := privateDirectoryProfile(parent); err != nil {
		return err
	}
	release, err := fixedGate(ctx, parent, true)
	if err != nil {
		return err
	}
	defer func() {
		returned = mergeCompletion(returned, release())
	}()

	captured, _, err := streamRetirementInput(ctx, parent, slot, proof)
	if errors.Is(err, fs.ErrNotExist) && !discard {
		source, _, sourceErr := streamRetirementInput(ctx, parent, leaf, proof)
		if sourceErr != nil {
			return sourceErr
		}
		if err := errors.Join(platformNamespaceHeld(parent, parent, leaf, slot, source, proof.NativeID, false), source.Close()); err != nil {
			return err
		}
		captured, _, err = streamRetirementInput(ctx, parent, slot, proof)
	}
	if err != nil && !(discard && errors.Is(err, fs.ErrNotExist)) {
		return err
	}
	if captured != nil {
		defer func() { returned = errors.Join(returned, captured.Close()) }()
	}
	if _, err := parent.Lstat(leaf); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	if discard && captured != nil {
		if err := removeProfiledPublication(parent, slot, captured, proof.NativeID, ""); err != nil {
			return err
		}
	}
	return syncDirectory(parent)
}

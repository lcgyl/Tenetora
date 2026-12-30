package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
)

// RestorePreviousPublication restores the original anchored inode, preserving
// derived-output ownership across rollback. A current proof permits replacing
// only our exact output; nil requires an absent public name. Caller validates
// its immutable backup immediately before calling this function.
func (s *Store) RestorePreviousPublication(ctx context.Context, previous PublicationProof, current *PublicationProof) error {
	return s.restorePreviousPublication(ctx, previous, current, nil)
}

func (s *Store) restorePreviousPublication(ctx context.Context, previous PublicationProof, current *PublicationProof, beforeFinal func(string) error) (returned error) {
	changed := false
	defer func() { returned = retainNamespaceEffects(returned, changed) }()
	if err := validatePublication(previous, s); err != nil {
		return err
	}
	if current != nil && (current.Path != previous.Path || validatePublication(*current, s) != nil) {
		return ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if previous.NativeProfile != "" {
		if err := operationSupported(ctx, authoredReplacementOperation, fs.FileMode(previous.Mode)); err != nil {
			return err
		}
	} else if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return err
	}
	directory, name, err := s.parent(previous.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, directory.Close()) }()
	_, anchor := splitRelative(previous.Anchor)
	_, original, err := selectExpectedFileVersion(ctx, directory, anchor, 64*1024*1024, publicationVersion(previous))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, original.retainedInput.Close()) }()
	if original.version != publicationVersion(previous) {
		return ErrChanged
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.checkPublicationFileUngated(ctx, previous, previous.Anchor); err != nil {
			return err
		}
		if err := original.check(ctx, directory, anchor, 64*1024*1024); err != nil {
			return err
		}
		if current != nil {
			return s.checkPublicationUngated(ctx, *current)
		}
		if _, err := directory.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return ErrChanged
		}
		return nil
	}
	if err := fixedGuard(directory, name); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	var selected *fixedInput
	if current != nil {
		_, selected, err = selectExpectedFileVersion(ctx, directory, name, 64*1024*1024, publicationVersion(*current))
		if err == nil && selected.version != publicationVersion(*current) {
			err = ErrChanged
		}
	} else {
		selected, err = fixedSelect(directory, name)
	}
	if err != nil {
		if selected != nil {
			err = errors.Join(err, selected.retainedInput.Close())
		}
		return err
	}
	defer func() {
		if selected != nil {
			returned = errors.Join(returned, selected.retainedInput.Close())
		}
	}()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := ".tenetora-write-" + hex.EncodeToString(nonce[:])
	if err := checkReplacementArtifacts(ctx, previous.Path, name, temporary, ""); err != nil {
		return err
	}
	if err := namespaceFileVersion(ctx, directory, directory, anchor, temporary, original, true); err != nil {
		return err
	}
	changed = true
	defer func() {
		if original.check(context.Background(), directory, temporary, 64*1024*1024) == nil {
			_ = removeProfiledPublication(directory, temporary, original.file, original.version.ID, original.version.NativeProfile)
		}
	}()
	parent, _ := splitRelative(previous.Path)
	temporaryPath := relativeJoin(parent, temporary)
	if beforeFinal != nil {
		if err := beforeFinal(temporaryPath); err != nil {
			return err
		}
	}
	if err := check(); err != nil {
		return err
	}
	if err := original.check(ctx, directory, temporary, 64*1024*1024); err != nil {
		return err
	}
	return s.publishFixed(ctx, directory, previous.Path, name, temporary, selected, publicationVersion(previous), func(*os.Root, string) error { return check() }, current == nil, true)
}

type PublicationProof struct {
	Format        string `json:"format"`
	Root          string `json:"root_sha256"`
	Path          string `json:"path"`
	Temporary     string `json:"temporary"`
	Anchor        string `json:"anchor"`
	ParentID      string `json:"parent_id"`
	FileID        string `json:"file_id"`
	SHA           string `json:"content_sha256"`
	Mode          uint32 `json:"mode"`
	NativeProfile string `json:"native_profile,omitempty"`
	Generation    string `json:"generation,omitempty"`
}

var publicationAnchor = lazypattern.New(`^\.tenetora-init-pub-[0-9a-f]{32}$`)
var publicationTemporary = lazypattern.New(`^\.tenetora-write-[0-9a-f]{32}$`)

func publicationVersion(proof PublicationProof) fixedVersion {
	return fixedVersion{ID: proof.FileID, SHA: proof.SHA, Mode: proof.Mode, NativeProfile: proof.NativeProfile, Generation: proof.Generation}
}

// A legacy proof has no file-generation witness. Preserve its exact wire
// bytes while allowing a newly issued journal to carry the stronger witness;
// that journal's live checks must still enforce its recorded generation.
func publicationMatchesVersion(proof PublicationProof, version fixedVersion) bool {
	if proof.Generation == "" {
		version.Generation = ""
	}
	return publicationVersion(proof) == version
}

// ValidatePublicationProof checks only the persisted record's syntax, native
// profile and store binding. It does not inspect any current file or grant
// ownership, recovery or mutation authority. Records remain syntactically
// valid after their anchors are cleaned; live use still requires the existing
// publication/input checks.
func (s *Store) ValidatePublicationProof(proof PublicationProof) error {
	return validatePublication(proof, s)
}

func validatePublication(value PublicationProof, store *Store) error {
	parent, _ := splitRelative(value.Path)
	anchorParent, anchor := splitRelative(value.Anchor)
	temporaryParent, temporary := splitRelative(value.Temporary)
	if value.Format != "tenetora-go-publication-v1" || value.Root != store.Fingerprint() || !removalDigest.MatchString(value.SHA) || value.Generation != "" && !removalDigest.MatchString(value.Generation) || value.Mode > 0777 || !platformValidProfile(value.Mode, value.NativeProfile) || !nativeProofID(value.ParentID) || !nativeProofID(value.FileID) || parent != anchorParent || parent != temporaryParent || !publicationAnchor.MatchString(anchor) || !publicationTemporary.MatchString(temporary) {
		return errors.New("invalid publication proof")
	}
	if _, err := components(value.Path); err != nil {
		return err
	}
	return nil
}
func (s *Store) checkPublicationUngated(ctx context.Context, proof PublicationProof) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePublication(proof, s); err != nil {
		return err
	}
	directory, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer directory.Close()
	parentID, err := removalDirectoryID(directory)
	if err != nil || parentID != proof.ParentID {
		return ErrChanged
	}
	_, anchor := splitRelative(proof.Anchor)
	_, held, err := selectExpectedFileVersion(ctx, directory, anchor, 64*1024*1024, publicationVersion(proof))
	if err != nil {
		return err
	}
	defer held.close()
	if held.version != publicationVersion(proof) {
		return ErrChanged
	}
	return held.check(ctx, directory, name, 64*1024*1024)
}

// CleanupPublication removes only the exact private anchor/temp identities from
// the committed proof. An anchor pins the inode even after failed publication,
// preventing inode reuse from turning a same-content foreign file into ours.
func (s *Store) CleanupPublication(ctx context.Context, proof PublicationProof) (returned error) {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := validatePublication(proof, s); err != nil {
		return err
	}
	directory, _, err := s.parent(proof.Path, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, directory.Close()) }()
	parentID, err := removalDirectoryID(directory)
	if err != nil || parentID != proof.ParentID {
		return ErrChanged
	}
	for _, relative := range []string{proof.Temporary, proof.Anchor} {
		_, name := splitRelative(relative)
		_, held, err := selectExpectedFileVersion(ctx, directory, name, 64*1024*1024, publicationVersion(proof))
		if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrChanged) {
			continue
		}
		if err != nil {
			return err
		}
		if held.version != publicationVersion(proof) {
			return errors.Join(ErrChanged, held.retainedInput.Close())
		}
		err = removeExactHeldFile(ctx, directory, name, held.retainedInput)
		err = errors.Join(err, held.retainedInput.Close())
		if err != nil {
			return err
		}
	}
	return syncDirectory(directory)
}

// CheckPublicationFile checks a captured location (for example an owned
// quarantine) against the anchored publication inode, not merely its bytes.
func (s *Store) checkPublicationFileUngated(ctx context.Context, proof PublicationProof, relative string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePublication(proof, s); err != nil {
		return err
	}
	anchorParent, anchor, err := s.parent(proof.Anchor, false)
	if err != nil {
		return err
	}
	defer anchorParent.Close()
	id, err := removalDirectoryID(anchorParent)
	if err != nil || id != proof.ParentID {
		return ErrChanged
	}
	_, held, err := selectExpectedFileVersion(ctx, anchorParent, anchor, 64*1024*1024, publicationVersion(proof))
	if err != nil {
		return err
	}
	defer held.close()
	if held.version != publicationVersion(proof) {
		return ErrChanged
	}
	selected, name, err := s.parent(relative, false)
	if err != nil {
		return err
	}
	defer selected.Close()
	return held.check(ctx, selected, name, 64*1024*1024)
}

// ReplacePublishedVersion checks publication identity inside the final file
// replacement predicate, after any earlier restore/backup I/O has completed.
func (s *Store) ReplacePublishedVersion(ctx context.Context, proof PublicationProof, content []byte, mode fs.FileMode, limit int64) error {
	if err := mutationSupported(ctx); err != nil {
		return err
	}
	if err := validatePublication(proof, s); err != nil {
		return err
	}
	if limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid publication replacement limit")
	}
	return s.writeModeAuthorizedContext(ctx, proof.Path, content, nil, false, func(directory *os.Root, name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, info, err := readRegularAt(directory, name, limit)
		if err != nil || contentDigest(raw) != proof.SHA || info.Mode().Perm() != fs.FileMode(proof.Mode) {
			return ErrChanged
		}
		id, err := publicationFileID(info)
		if err != nil || id != proof.FileID {
			return ErrChanged
		}
		return s.checkPublicationUngated(ctx, proof)
	}, mode, nil, true)
}

func (s *Store) CheckPublication(ctx context.Context, proof PublicationProof) (gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	release, err := fixedReadGateContext(ctx, parent, name)
	if err != nil {
		return err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	if err := s.checkPublicationUngated(ctx, proof); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}

func (s *Store) CheckPublicationFile(ctx context.Context, proof PublicationProof, relative string) (gateReturnedError error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	parent, name, err := s.parent(proof.Path, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	release, err := fixedReadGateContext(ctx, parent, name)
	if err != nil {
		return err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	if err := s.checkPublicationFileUngated(ctx, proof, relative); err != nil {
		return err
	}
	return publicationReadContextError(ctx)
}

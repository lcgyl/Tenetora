package safeio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"runtime"
)

// CheckPublicationRemoval observes the entire scene for one already issued
// publication/removal pair. It neither recovers that scene nor authorizes a
// removal. Missing completed carriers are allowed; every remaining object must
// still match the original pair before a caller may mutate a sibling object.
func (s *Store) CheckPublicationRemoval(ctx context.Context, publication PublicationProof, removal RemovalProof) (returned error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if err := validatePublication(publication, s); err != nil {
		return err
	}
	if err := ValidateRemovalProof(removal); err != nil {
		return err
	}
	native := nativeRemovalFields(removal)
	if native != (runtime.GOOS == "windows") || removal.Original != publication.Path || removal.SHA256 != publication.SHA || publication.Mode != 0600 || publication.NativeProfile != "" {
		return ErrChanged
	}
	if native && (removal.FileID != publication.FileID || removal.ParentID != publication.ParentID || removal.Anchor != publication.Anchor || publication.Mode != 0600 || publication.NativeProfile != "") {
		return ErrChanged
	}
	parent, name, err := s.parent(publication.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, parent.Close()) }()
	fence, closeFence, err := s.fixedRecoveryFence(ctx, publication.Path, parent)
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, closeFence()) }()
	release, err := fixedGate(ctx, parent, false)
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, release()) }()
	if err := fence(); err != nil {
		return err
	}
	parentID, err := removalDirectoryID(parent)
	if err != nil || parentID != publication.ParentID {
		return errors.Join(ErrChanged, err)
	}
	if err := checkRemovalParentProfile(ctx, parent, publication.ParentID, removal); err != nil {
		return err
	}

	type leaf struct {
		parent *os.Root
		name   string
		input  *fixedInput
		limit  int64
	}
	var leaves []leaf
	var quarantine *os.Root
	defer func() {
		for n := len(leaves) - 1; n >= 0; n-- {
			if leaves[n].input != nil {
				returned = mergeCompletion(returned, leaves[n].input.Close())
			}
		}
		if quarantine != nil {
			returned = mergeCompletion(returned, quarantine.Close())
		}
	}()
	selectLeaf := func(root *os.Root, name string, expected fixedVersion, limit int64, expectedRaw []byte) (bool, error) {
		if err := publicationReadIdentity(ctx, root, name, expected.ID); err != nil {
			return false, err
		}
		_, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			leaves = append(leaves, leaf{parent: root, name: name})
			return false, nil
		}
		if err != nil {
			return false, err
		}
		raw, input, err := selectPrivateFileVersion(ctx, root, name, limit, expected)
		if err != nil {
			return false, err
		}
		leaves = append(leaves, leaf{root, name, input, limit})
		if err := validateInputPurpose(input.file, input.info, InputPrivateState); err != nil {
			return false, err
		}
		if input.version.Mode != expected.Mode || input.version.SHA != expected.SHA || expected.ID != "" && input.version != expected || expectedRaw != nil && !bytes.Equal(raw, expectedRaw) {
			return false, ErrChanged
		}
		return true, input.check(ctx, root, name, limit)
	}

	_, private := splitRelative(removal.PrivatePath)
	if err := publicationReadIdentity(ctx, parent, private, removal.DirectoryID); err != nil {
		return err
	}
	var directory directoryVersion
	if info, err := parent.Lstat(private); err == nil {
		if !info.IsDir() || redirected(info) {
			return ErrChanged
		}
		quarantine, err = parent.OpenRoot(private)
		if err != nil {
			return err
		}
		if err := privateDirectoryProfile(quarantine); err != nil {
			return err
		}
		if err := checkPrivateRemovalDirectory(quarantine, removal.DirectoryID); err != nil {
			return err
		}
		directory, err = selectDirectoryVersion(quarantine)
		if err != nil || directory.id != removal.DirectoryID {
			return errors.Join(ErrChanged, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	checkDirectory := func() error {
		if quarantine == nil {
			if _, err := parent.Lstat(private); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(ErrChanged, err)
			}
			return nil
		}
		if err := directory.check(quarantine); err != nil {
			return err
		}
		live, err := parent.OpenRoot(private)
		if err != nil {
			return err
		}
		err = mergeCompletion(directory.check(live), live.Close())
		if err != nil {
			return err
		}
		listing, err := quarantine.Open(".")
		if err != nil {
			return err
		}
		entries, readErr := listing.ReadDir(3)
		closeErr := listing.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 2 {
			return errors.Join(ErrChanged, readErr, closeErr)
		}
		for _, entry := range entries {
			if entry.Name() != "value" && entry.Name() != "receipt.json" {
				return ErrChanged
			}
		}
		return mergeCompletion(privateDirectoryProfile(quarantine), checkPrivateRemovalDirectory(quarantine, removal.DirectoryID))
	}
	if err := checkDirectory(); err != nil {
		return err
	}

	var receiptRaw []byte
	if native {
		receiptRaw, err = json.Marshal(struct {
			Format string       `json:"format"`
			Root   string       `json:"root_sha256"`
			Proof  RemovalProof `json:"proof"`
		}{"tenetora-go-private-publication-removal-windows-v1", s.Fingerprint(), removal})
	} else {
		receiptRaw, err = json.Marshal(removalRecord{"tenetora-go-removal-v1", s.Fingerprint(), removal.Original, removal.SHA256, removal.MaxBytes, removal.DirectoryID})
	}
	if err != nil {
		return err
	}
	receiptVersion := fixedVersion{ID: removal.ReceiptFileID, SHA: contentDigest(receiptRaw), Mode: 0600}
	sidecar, err := selectLeaf(parent, private+".receipt.json", receiptVersion, 32*1024, receiptRaw)
	if err != nil {
		return err
	}
	internal := false
	if quarantine != nil {
		internal, err = selectLeaf(quarantine, "receipt.json", receiptVersion, 32*1024, receiptRaw)
		if err != nil {
			return err
		}
		if !internal && !sidecar {
			return ErrChanged
		}
	}
	version := publicationVersion(publication)
	canonical, err := selectLeaf(parent, name, version, removal.MaxBytes, nil)
	if err != nil {
		return err
	}
	value := false
	if quarantine != nil {
		value, err = selectLeaf(quarantine, "value", version, removal.MaxBytes, nil)
		if err != nil {
			return err
		}
	}
	if native && canonical && value {
		return ErrChanged
	}
	_, anchorName := splitRelative(publication.Anchor)
	anchor, err := selectLeaf(parent, anchorName, version, removal.MaxBytes, nil)
	if err != nil {
		return err
	}
	_, temporaryName := splitRelative(publication.Temporary)
	if _, err := selectLeaf(parent, temporaryName, version, removal.MaxBytes, nil); err != nil {
		return err
	}
	if !anchor && (canonical || value || native && quarantine != nil) {
		return ErrChanged
	}
	// Keep all selected members and absence witnesses until the final complete
	// pass; a second member cannot arrive while the first is being checked.
	for _, selected := range leaves {
		if selected.input != nil {
			if err := validateInputPurpose(selected.input.file, selected.input.info, InputPrivateState); err != nil {
				return err
			}
			if err := selected.input.check(ctx, selected.parent, selected.name, selected.limit); err != nil {
				return err
			}
		} else if _, err := selected.parent.Lstat(selected.name); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
	}
	if err := checkDirectory(); err != nil {
		return err
	}
	if err := checkRemovalParentProfile(ctx, parent, publication.ParentID, removal); err != nil {
		return err
	}
	return mergeCompletion(fence(), publicationReadContextError(ctx))
}

func checkPrivateRemovalDirectory(root *os.Root, expectedID string) (returned error) {
	file, err := openMetadataObject(root, ".", true, MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = mergeCompletion(returned, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	id, err := publicationHandleID(file)
	if err != nil || id != expectedID {
		return errors.Join(ErrChanged, err)
	}
	observed, err := observeMetadata(file, info, id, MetadataPrivateOwned)
	if err != nil || observed.facts.Kind != "directory" || !observed.facts.OwnerVerified {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

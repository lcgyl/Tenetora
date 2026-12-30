package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const windowsRemovalFormat = "tenetora-go-private-publication-removal-windows-v1"

type windowsRemovalRecord struct {
	Format string       `json:"format"`
	Root   string       `json:"root_sha256"`
	Proof  RemovalProof `json:"proof"`
}

// Same-package fault seams only; no CLI/environment/receipt can install them.
type windowsRemovalHooks struct {
	afterAuthorize func() error
	afterCapture   func() error
	afterDiscard   func() error
	afterAlias     func() error
	afterDirectory func() error
}

type windowsPublishedRemoval struct {
	store       *Store
	parent      *os.Root
	selected    *windowsCreationParent
	quarantine  *os.Root
	qfile       *os.File
	receipt     *os.File
	original    *fixedInput
	anchor      *fixedInput
	proof       RemovalProof
	record      []byte
	private     string
	name        string
	receiptName string
	release     func() error
	hooks       *windowsRemovalHooks
}

func (s *Store) removePublishedPlatform(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof) error, guard func() error) error {
	return s.removePublishedWindows(ctx, publication, limit, authorize, guard, nil)
}

func (s *Store) removePublishedAnchored(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof, PublicationProof) error, guard func() error) error {
	// The original Windows receipt identity is part of the native removal proof.
	return s.removePublishedPlatform(ctx, publication, limit, func(proof RemovalProof) error { return authorize(proof, PublicationProof{}) }, guard)
}

func (s *Store) removePublishedWindows(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof) error, guard func() error, hooks *windowsRemovalHooks) (returned error) {
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return err
	}
	if authorize == nil || limit <= 0 || limit > 64*1024*1024 || publication.Mode != 0600 || publication.NativeProfile != "" {
		return errWindowsWriteIntegration
	}
	if err := validatePublication(publication, s); err != nil {
		return err
	}
	r, err := s.windowsRemovalParent(ctx, publication.Path, publication.ParentID)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, r.close()) }()
	r.hooks = hooks
	_, r.anchor, err = selectExpectedFileVersion(ctx, r.parent, leafOf(publication.Anchor), limit, publicationVersion(publication))
	if err != nil {
		return err
	}
	if r.anchor.version != publicationVersion(publication) {
		return ErrChanged
	}
	_, r.original, err = selectExpectedFileVersion(ctx, r.parent, r.name, limit, publicationVersion(publication))
	if err != nil {
		return err
	}
	if err := r.original.check(ctx, r.parent, r.name, limit); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	r.private = ".tenetora-remove-" + hex.EncodeToString(nonce[:])
	qfile, qid, err := windowsCreatePrivateChild(ctx, r.parent, r.private, true)
	if err != nil {
		return err
	} // Unknown late-created state is preserved.
	r.qfile = qfile
	r.quarantine, err = windowsOpenCreatedRoot(ctx, r.parent, r.private, qfile, qid)
	if err != nil {
		return err
	}
	r.receipt, _, err = windowsCreatePrivateChild(ctx, r.quarantine, "receipt.json", false)
	if err != nil {
		return err
	}
	receiptID, err := publicationHandleID(r.receipt)
	if err != nil {
		return err
	}
	parentKey, _ := splitRelative(publication.Path)
	r.proof = RemovalProof{PrivatePath: relativeJoin(parentKey, r.private), DirectoryID: qid.String(), Original: publication.Path, SHA256: publication.SHA, MaxBytes: limit,
		FileID: publication.FileID, ParentID: publication.ParentID, Anchor: publication.Anchor, ReceiptFileID: receiptID, ParentSecurity: r.selected.security}
	if err := ValidateRemovalProof(r.proof); err != nil {
		return err
	}
	r.record, err = json.Marshal(windowsRemovalRecord{windowsRemovalFormat, s.Fingerprint(), r.proof})
	if err != nil {
		return err
	}
	if _, err := r.receipt.Write(r.record); err != nil {
		return err
	}
	if err := syncHeldPublication(r.receipt); err != nil {
		return err
	}
	reader, err := windowsRemovalReadFile(ctx, r.quarantine, "receipt.json")
	if err != nil {
		return err
	}
	if err := checkWindowsRemovalFile(ctx, r.quarantine, "receipt.json", reader, r.proof.ReceiptFileID, r.record); err != nil {
		_ = reader.Close()
		return err
	}
	closeWriterErr := r.receipt.Close()
	r.receipt = reader
	if closeWriterErr != nil {
		return closeWriterErr
	}
	if err := windowsSyncDirectory(r.quarantine); err != nil {
		return err
	}
	if err := windowsSyncDirectory(r.parent); err != nil {
		return err
	}
	// The caller keeps its original domain lock. The short parent gate is
	// released only for a nonmutating owner callback so existing public readers
	// cannot deadlock; reacquisition fences every original ID before mutation.
	if err := r.ownerCall(ctx, func() error { return authorize(r.proof) }); err != nil {
		return err
	}
	if hooks != nil && hooks.afterAuthorize != nil {
		if err := hooks.afterAuthorize(); err != nil {
			return err
		}
	}
	if err := r.fence(ctx); err != nil {
		return err
	}
	if err := r.original.check(ctx, r.parent, r.name, limit); err != nil {
		return err
	}
	if err := windowsRemovalRename(ctx, r.parent, r.quarantine, r.name, "value", r.original); err != nil {
		return err
	}
	if err := r.flushCapture(ctx); err != nil {
		return err
	}
	if hooks != nil && hooks.afterCapture != nil {
		if err := hooks.afterCapture(); err != nil {
			return err
		}
	}
	return r.finishCaptured(ctx, guard)
}

func leafOf(path string) string { _, name := splitRelative(path); return name }

func (s *Store) windowsRemovalParent(ctx context.Context, path, parentID string) (*windowsPublishedRemoval, error) {
	parent, name, err := s.parent(path, false)
	if err != nil {
		return nil, err
	}
	r := &windowsPublishedRemoval{store: s, parent: parent, name: name}
	fail := func(cause error) (*windowsPublishedRemoval, error) { return nil, errors.Join(cause, r.close()) }
	r.selected, err = selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return fail(err)
	}
	if r.selected.id.String() != parentID {
		return fail(ErrChanged)
	}
	// The containing Git hooks directory may have ordinary inherited access.
	// Its exact ID and descriptor stay pinned by selected; only the proven
	// publication and the newly created recovery objects must be private.
	r.release, err = fixedGate(ctx, parent, true)
	if err != nil {
		return fail(err)
	}
	if err := r.selected.check(ctx); err != nil {
		return fail(err)
	}
	return r, nil
}

func (r *windowsPublishedRemoval) ownerCall(ctx context.Context, callback func() error) error {
	if r.release != nil {
		releaseErr := r.release()
		r.release = nil
		if releaseErr != nil {
			return releaseErr
		}
	}
	err := callback()
	release, gateErr := fixedGate(ctx, r.parent, true)
	if gateErr != nil {
		return mergeCompletion(err, gateErr)
	}
	r.release = release
	return errors.Join(err, r.selected.check(ctx))
}

func (r *windowsPublishedRemoval) close() (returned error) {
	if r.original != nil {
		returned = errors.Join(returned, r.original.retainedInput.Close())
	}
	if r.anchor != nil {
		returned = errors.Join(returned, r.anchor.retainedInput.Close())
	}
	if r.receipt != nil {
		returned = errors.Join(returned, r.receipt.Close())
	}
	if r.quarantine != nil {
		returned = errors.Join(returned, r.quarantine.Close())
	}
	if r.qfile != nil {
		returned = errors.Join(returned, r.qfile.Close())
	}
	if r.selected != nil {
		returned = errors.Join(returned, r.selected.file.Close())
	}
	if r.release != nil {
		returned = mergeCompletion(returned, r.release())
		r.release = nil
	}
	if r.parent != nil {
		returned = errors.Join(returned, r.parent.Close())
	}
	return returned
}

func checkWindowsRemovalFile(ctx context.Context, parent *os.Root, name string, file *os.File, id string, content []byte) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	actual, err := publicationHandleID(file)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	if err := applyPublicationMode(file, 0600); err != nil {
		return err
	}
	if _, err := publicationFileIDAt(parent, name, file); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || info.Size() != int64(len(content)) {
		return errors.Join(ErrChanged, err)
	}
	raw := make([]byte, len(content))
	if _, err := file.ReadAt(raw, 0); err != nil || !bytes.Equal(raw, content) {
		return errors.Join(ErrChanged, err)
	}
	return mutationContext(ctx)
}

func (r *windowsPublishedRemoval) fence(ctx context.Context) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := r.selected.check(ctx); err != nil {
		return err
	}
	if r.selected.id.String() != r.proof.ParentID {
		return ErrChanged
	}
	if err := r.checkParentSecurity(ctx); err != nil {
		return err
	}
	if r.quarantine != nil {
		id, err := publicationHandleID(r.qfile)
		if err != nil || id != r.proof.DirectoryID {
			return errors.Join(ErrChanged, err)
		}
		if _, err := publicationFileIDAt(r.parent, r.private, r.qfile); err != nil {
			return err
		}
		if err := privateDirectoryProfile(r.quarantine); err != nil {
			return err
		}
		if err := r.checkInventory(); err != nil {
			return err
		}
	}
	if r.receipt != nil {
		parent, name := r.quarantine, "receipt.json"
		if r.receiptName != "" {
			parent, name = r.parent, r.receiptName
		}
		if err := checkWindowsRemovalFile(ctx, parent, name, r.receipt, r.proof.ReceiptFileID, r.record); err != nil {
			return err
		}
	}
	if r.anchor != nil {
		if r.anchor.version.ID != r.proof.FileID || r.anchor.version.SHA != r.proof.SHA256 || r.anchor.version.Mode != 0600 || r.anchor.version.NativeProfile != "" {
			return ErrChanged
		}
		if err := r.anchor.check(ctx, r.parent, leafOf(r.proof.Anchor), r.proof.MaxBytes); err != nil {
			return err
		}
	}
	if r.original != nil && r.original.version != (fixedVersion{ID: r.proof.FileID, SHA: r.proof.SHA256, Mode: 0600}) {
		return ErrChanged
	}
	return r.selected.check(ctx)
}

func (r *windowsPublishedRemoval) checkInventory() error {
	file, err := r.quarantine.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(3)
	closeErr := file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if len(entries) > 2 {
		return ErrChanged
	}
	for _, entry := range entries {
		if entry.Name() != "receipt.json" && entry.Name() != "value" || !entry.Type().IsRegular() {
			return ErrChanged
		}
	}
	return nil
}

func (r *windowsPublishedRemoval) publicAbsent() error {
	if _, err := r.parent.Lstat(r.name); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func (r *windowsPublishedRemoval) flushCapture(ctx context.Context) error {
	if err := r.fence(ctx); err != nil {
		return err
	}
	if err := r.original.check(ctx, r.quarantine, "value", r.proof.MaxBytes); err != nil {
		return err
	}
	if err := windowsSyncDirectory(r.quarantine); err != nil {
		return err
	}
	if err := windowsSyncDirectory(r.parent); err != nil {
		return err
	}
	return r.fence(ctx)
}

func (r *windowsPublishedRemoval) finishCaptured(ctx context.Context, guard func() error) error {
	if err := r.fence(ctx); err != nil {
		return err
	}
	if err := r.original.check(ctx, r.quarantine, "value", r.proof.MaxBytes); err != nil {
		return err
	}
	if err := r.publicAbsent(); err != nil {
		return err
	} // Preserve both capture and a foreign public version.
	if guard != nil {
		refused := r.ownerCall(ctx, guard)
		if err := r.fence(ctx); err != nil {
			return errors.Join(refused, err)
		}
		if err := r.original.check(ctx, r.quarantine, "value", r.proof.MaxBytes); err != nil {
			return errors.Join(refused, err)
		}
		if err := r.publicAbsent(); err != nil {
			return errors.Join(refused, err)
		}
		if refused != nil {
			if err := windowsRemovalRename(ctx, r.quarantine, r.parent, "value", r.name, r.original); err != nil {
				return errors.Join(refused, err)
			}
			if err := windowsSyncDirectory(r.parent); err != nil {
				return errors.Join(refused, err)
			}
			if err := windowsSyncDirectory(r.quarantine); err != nil {
				return errors.Join(refused, err)
			}
			return errors.Join(refused, r.finishDirectory(ctx))
		}
	}
	if err := r.fence(ctx); err != nil {
		return err
	}
	if err := r.publicAbsent(); err != nil {
		return err
	}
	if err := r.original.check(ctx, r.quarantine, "value", r.proof.MaxBytes); err != nil {
		return err
	}
	if err := windowsRemovalDispose(ctx, r.quarantine, "value", r.original.file, r.proof.FileID, r.proof.SHA256, r.proof.MaxBytes); err != nil {
		return err
	}
	if err := windowsSyncDirectory(r.quarantine); err != nil {
		return err
	}
	if r.hooks != nil && r.hooks.afterDiscard != nil {
		if err := r.hooks.afterDiscard(); err != nil {
			return err
		}
	}
	return r.finishDirectory(ctx)
}

func (r *windowsPublishedRemoval) finishDirectory(ctx context.Context) error {
	if err := r.fence(ctx); err != nil {
		return err
	}
	file, err := r.quarantine.Open(".")
	if err != nil {
		return err
	}
	entries, readErr := file.ReadDir(2)
	closeErr := file.Close()
	if closeErr != nil {
		return closeErr
	}
	if len(entries) > 1 {
		return errors.New("unknown removal recovery data; preserved")
	}
	if len(entries) == 1 && (entries[0].Name() != "receipt.json" || !entries[0].Type().IsRegular()) {
		return errors.New("unknown removal recovery entry; preserved")
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	done := r.private + ".receipt.json"
	if r.receiptName == "" {
		if err := platformNamespaceHeld(r.quarantine, r.parent, "receipt.json", done, r.receipt, r.proof.ReceiptFileID, true); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := checkWindowsRemovalFile(ctx, r.parent, done, r.receipt, r.proof.ReceiptFileID, r.record); err != nil {
			return err
		}
		if err := windowsSyncDirectory(r.parent); err != nil {
			return err
		}
		alias, err := windowsRemovalReadFile(ctx, r.parent, done)
		if err != nil {
			return err
		}
		keepAlias := false
		defer func() {
			if !keepAlias {
				_ = alias.Close()
			}
		}()
		if err := checkWindowsRemovalFile(ctx, r.parent, done, alias, r.proof.ReceiptFileID, r.record); err != nil {
			return err
		}
		if err := r.fence(ctx); err != nil {
			return err
		}
		if err := windowsRemovalDispose(ctx, r.quarantine, "receipt.json", r.receipt, r.proof.ReceiptFileID, contentDigest(r.record), int64(len(r.record))); err != nil {
			return err
		}
		closeErr := r.receipt.Close()
		r.receipt = alias
		keepAlias = true
		r.receiptName = done
		if closeErr != nil {
			return closeErr
		}
		if err := windowsSyncDirectory(r.quarantine); err != nil {
			return err
		}
	}
	if r.hooks != nil && r.hooks.afterAlias != nil {
		if err := r.hooks.afterAlias(); err != nil {
			return err
		}
	}
	if err := r.fence(ctx); err != nil {
		return err
	}
	if err := r.quarantine.Close(); err != nil {
		return err
	}
	r.quarantine = nil
	if err := windowsDisposeHeld(r.parent, r.private, r.qfile, r.proof.DirectoryID, true); err != nil {
		return err
	}
	if err := windowsSyncDirectory(r.parent); err != nil {
		return err
	}
	if r.hooks != nil && r.hooks.afterDirectory != nil {
		if err := r.hooks.afterDirectory(); err != nil {
			return err
		}
	}
	if err := r.selected.check(ctx); err != nil {
		return err
	}
	if err := checkWindowsRemovalFile(ctx, r.parent, done, r.receipt, r.proof.ReceiptFileID, r.record); err != nil {
		return err
	}
	if err := windowsRemovalDispose(ctx, r.parent, done, r.receipt, r.proof.ReceiptFileID, contentDigest(r.record), int64(len(r.record))); err != nil {
		return err
	}
	if err := windowsSyncDirectory(r.parent); err != nil {
		return err
	}
	return r.selected.check(ctx)
}

func (s *Store) recoverRemovalPlatform(ctx context.Context, proof RemovalProof, guards ...func() error) (returned error) {
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return err
	}
	if !nativeRemovalFields(proof) {
		return errWindowsWriteIntegration
	}
	if err := ValidateRemovalProof(proof); err != nil {
		return err
	}
	if len(guards) > 1 {
		return errors.New("at most one recovery content guard is supported")
	}
	var guard func() error
	if len(guards) == 1 {
		guard = guards[0]
	}
	r, err := s.windowsRemovalParent(ctx, proof.Original, proof.ParentID)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, r.close()) }()
	r.proof = proof
	if err := r.checkParentSecurity(ctx); err != nil {
		return err
	}
	r.private = leafOf(proof.PrivatePath)
	r.record, err = json.Marshal(windowsRemovalRecord{windowsRemovalFormat, s.Fingerprint(), proof})
	if err != nil {
		return err
	}
	// Select only the existing original directory and receipt identities.
	// Neither a capture nor a receipt is reconstructed from serialized facts.
	qfile, qid, qerr := r.openQuarantine(ctx)
	if qerr == nil {
		r.qfile = qfile
		if qid.String() != proof.DirectoryID {
			return ErrChanged
		}
		r.quarantine, err = windowsOpenCreatedRoot(ctx, r.parent, r.private, qfile, qid)
		if err != nil {
			return err
		}
	} else if !errors.Is(qerr, fs.ErrNotExist) {
		return qerr
	}
	receiptParent, receiptName := r.quarantine, "receipt.json"
	if receiptParent == nil {
		receiptParent, receiptName = r.parent, r.private+".receipt.json"
		r.receiptName = receiptName
	}
	r.receipt, err = windowsRemovalReadFile(ctx, receiptParent, receiptName)
	if errors.Is(err, fs.ErrNotExist) && r.quarantine != nil {
		r.receiptName = r.private + ".receipt.json"
		r.receipt, err = windowsRemovalReadFile(ctx, r.parent, r.receiptName)
		receiptParent, receiptName = r.parent, r.receiptName
	}
	if errors.Is(err, fs.ErrNotExist) && r.quarantine == nil {
		// An earlier exact cleanup may be complete. Preserve any reappeared
		// public data; idempotence is never authority to unlink by name.
		if err := r.checkAbsentOrOriginalPublic(ctx); err != nil {
			return err
		}
		if err := windowsSyncDirectory(r.parent); err != nil {
			return err
		}
		return r.selected.check(ctx)
	}
	if err != nil {
		return err
	}
	if err := checkWindowsRemovalFile(ctx, receiptParent, receiptName, r.receipt, proof.ReceiptFileID, r.record); err != nil {
		return err
	}
	var record windowsRemovalRecord
	if err := strictjson.DecodeFields(r.record, &record, "format", "root_sha256", "proof"); err != nil {
		return err
	}
	if record.Format != windowsRemovalFormat || record.Root != s.Fingerprint() || record.Proof != proof {
		return ErrChanged
	}
	if r.quarantine == nil {
		if err := r.selected.check(ctx); err != nil {
			return err
		}
		if err := r.checkAbsentOrOriginalPublic(ctx); err != nil {
			return err
		}
		if err := windowsRemovalDispose(ctx, r.parent, r.receiptName, r.receipt, proof.ReceiptFileID, contentDigest(r.record), int64(len(r.record))); err != nil {
			return err
		}
		if err := windowsSyncDirectory(r.parent); err != nil {
			return err
		}
		return r.selected.check(ctx)
	}
	version := fixedVersion{ID: proof.FileID, SHA: proof.SHA256, Mode: 0600}
	_, r.anchor, err = selectExpectedFileVersion(ctx, r.parent, leafOf(proof.Anchor), proof.MaxBytes, version)
	if err != nil {
		return err
	}
	if r.anchor.version != version {
		return ErrChanged
	}
	if err := r.fence(ctx); err != nil {
		return err
	}
	if _, err := r.quarantine.Lstat("value"); errors.Is(err, fs.ErrNotExist) {
		if _, publicErr := r.parent.Lstat(r.name); publicErr == nil {
			_, r.original, err = selectExpectedFileVersion(ctx, r.parent, r.name, proof.MaxBytes, version)
			if err != nil {
				return err
			}
			if err := r.original.check(ctx, r.parent, r.name, proof.MaxBytes); err != nil {
				return err
			}
			if err := windowsRemovalRename(ctx, r.parent, r.quarantine, r.name, "value", r.original); err != nil {
				return err
			}
			if err := r.flushCapture(ctx); err != nil {
				return err
			}
		} else if !errors.Is(publicErr, fs.ErrNotExist) {
			return publicErr
		} else {
			return r.finishDirectory(ctx)
		}
	} else if err != nil {
		return err
	} else {
		_, r.original, err = selectExpectedFileVersion(ctx, r.quarantine, "value", proof.MaxBytes, version)
		if err != nil {
			return err
		}
	}
	return r.finishCaptured(ctx, guard)
}

// After all recovery metadata is gone a refused guard may already have
// restored the original public object. Exact full-ID permits a no-op retry,
// never a new deletion. A same-byte replacement remains foreign.
func (r *windowsPublishedRemoval) checkAbsentOrOriginalPublic(ctx context.Context) error {
	_, err := r.parent.Lstat(r.name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	version := fixedVersion{ID: r.proof.FileID, SHA: r.proof.SHA256, Mode: 0600}
	_, held, err := selectExpectedFileVersion(ctx, r.parent, r.name, r.proof.MaxBytes, version)
	if err != nil {
		return err
	}
	defer held.close()
	if held.version != version {
		return ErrChanged
	}
	return held.check(ctx, r.parent, r.name, r.proof.MaxBytes)
}

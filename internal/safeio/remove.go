package safeio

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

var ErrChanged = errors.New("governance resource changed; current data preserved")
var removalName = lazypattern.New(`^\.tenetora-remove-[0-9a-f]{32}$`)
var removalDigest = lazypattern.New(`^[0-9a-f]{64}$`)
var removalDirectoryPattern = lazypattern.New(`^unix-[0-9a-f]+-[0-9a-f]+$`)

type removalRecord struct {
	Format          string `json:"format"`
	RootFingerprint string `json:"root_fingerprint"`
	Original        string `json:"original"`
	SHA256          string `json:"sha256"`
	MaxBytes        int64  `json:"max_bytes"`
	DirectoryID     string `json:"directory_id"`
}

func relativeJoin(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}
func splitRelative(path string) (string, string) {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return "", path
	}
	return path[:i], path[i+1:]
}

func openRegularAt(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || redirected(info) {
		return nil, nil, errors.New("removal input is not an unredirected regular file")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|nonblockingFlag(), 0)
	if err != nil {
		return nil, nil, err
	}
	actual, err := file.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		file.Close()
		return nil, nil, ErrChanged
	}
	return file, actual, nil
}

func readRegularAt(root *os.Root, name string, limit int64) ([]byte, fs.FileInfo, error) {
	file, actual, err := openRegularAt(root, name)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(raw)) > limit {
		return nil, nil, errors.New("removal input exceeds bound")
	}
	return raw, actual, nil
}

func contentDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// RemoveIfDigest removes only an expected content version. A private, durable
// quarantine record precedes the atomic move, so recovery can finish a known
// removal without deleting a new file at the original public name. Callers
// hold their domain lock; this is local consistency, not a signature boundary.
func (s *Store) RemoveIfDigest(ctx context.Context, path, expected string, limit int64) error {
	return s.removeIfDigest(ctx, path, expected, limit, nil, nil)
}

func (s *Store) removeIfDigest(ctx context.Context, path, expected string, limit int64, beforeMove func() error, afterMove func(string) error) error {
	return s.removeWithProof(ctx, path, expected, limit, beforeMove, afterMove, nil, nil, nil)
}

// RemovalProof identifies one prepared removal directory. Domain owners must
// durably bind this proof to their validated metadata before authorizing the
// move, then recover only that exact proof rather than scanning shared paths.
type RemovalProof struct {
	PrivatePath   string `json:"private_path"`
	DirectoryID   string `json:"directory_id"`
	Original      string `json:"original"`
	SHA256        string `json:"sha256"`
	MaxBytes      int64  `json:"max_bytes"`
	FileID        string `json:"file_id,omitempty"`
	ParentID      string `json:"parent_id,omitempty"`
	Anchor        string `json:"anchor,omitempty"`
	ReceiptFileID string `json:"receipt_file_id,omitempty"`
	// Windows recovery retains the original ordinary parent's access state.
	// Omission keeps the legacy private-parent and POSIX wire contracts.
	ParentSecurity string `json:"parent_security_sha256,omitempty"`
}

func ValidateRemovalProof(value RemovalProof) error {
	if _, err := components(value.PrivatePath); err != nil {
		return err
	}
	if _, err := components(value.Original); err != nil {
		return err
	}
	parent, name := splitRelative(value.PrivatePath)
	originalParent, _ := splitRelative(value.Original)
	if parent != originalParent || !removalName.MatchString(name) || !removalDigest.MatchString(value.SHA256) || value.MaxBytes <= 0 || value.MaxBytes > 64*1024*1024 {
		return errors.New("invalid exact removal proof")
	}
	if nativeRemovalFields(value) {
		return validateWindowsRemovalProof(value)
	}
	if !removalDirectoryPattern.MatchString(value.DirectoryID) {
		return errors.New("invalid POSIX removal directory identity")
	}
	return nil
}

func (s *Store) RemoveWithProof(ctx context.Context, path, expected string, limit int64, authorize func(RemovalProof) error, beforeDiscard ...func() error) error {
	if authorize == nil {
		return errors.New("content removal requires a durable owner authorization callback")
	}
	if len(beforeDiscard) > 1 {
		return errors.New("at most one captured-content guard is supported")
	}
	var guard func() error
	if len(beforeDiscard) == 1 {
		guard = beforeDiscard[0]
	}
	return s.removeWithProof(ctx, path, expected, limit, nil, nil, authorize, guard, nil)
}

func (s *Store) RemovePublishedWithProof(ctx context.Context, publication PublicationProof, limit int64, authorize func(RemovalProof) error, beforeDiscard ...func() error) error {
	if authorize == nil {
		return errors.New("publication removal requires durable authorization")
	}
	if len(beforeDiscard) > 1 {
		return errors.New("at most one captured-publication guard is supported")
	}
	var guard func() error
	if len(beforeDiscard) == 1 {
		guard = beforeDiscard[0]
	}
	return s.removePublishedPlatform(ctx, publication, limit, authorize, guard)
}

func (s *Store) removeWithProof(ctx context.Context, path, expected string, limit int64, beforeMove func() error, afterMove func(string) error, authorize func(RemovalProof) error, beforeDiscard func() error, authorizeReceipt func(RemovalProof, PublicationProof) error, publications ...PublicationProof) (returned error) {
	if len(publications) > 1 {
		return errors.New("at most one publication identity is supported")
	}
	var publication *PublicationProof
	if len(publications) == 1 {
		publication = &publications[0]
		if publication.Path != path || publication.SHA != expected {
			return ErrChanged
		}
		if err := s.CheckPublication(ctx, *publication); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := mutationSupported(ctx); err != nil {
		return err
	}
	if !removalDigest.MatchString(expected) || limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid content-bound removal request")
	}
	parent, name, err := s.parent(path, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	raw, info, err := readRegularAt(parent, name, limit)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if contentDigest(raw) != expected {
		return ErrChanged
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	private := ".tenetora-remove-" + hex.EncodeToString(nonce[:])
	quarantine, err := createPrivateDirectory(ctx, parent, private)
	if err != nil {
		return err
	}
	defer quarantine.Close()
	directoryID, err := removalDirectoryID(quarantine)
	if err != nil {
		return err
	}
	record := removalRecord{Format: "tenetora-go-removal-v1", RootFingerprint: s.Fingerprint(), Original: path, SHA256: expected, MaxBytes: limit}
	record.DirectoryID = directoryID
	receipt, _ := json.Marshal(record)
	file, err := createPrivateFile(ctx, quarantine, "receipt.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	_, err = file.Write(receipt)
	if err == nil {
		err = file.Sync()
	}
	var receiptID string
	if err == nil && authorizeReceipt != nil {
		receiptID, err = publicationHandleID(file)
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := syncDirectory(quarantine); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	parentKey, _ := splitRelative(path)
	recoveryPath := relativeJoin(parentKey, private) + "/value"
	proof := RemovalProof{PrivatePath: relativeJoin(parentKey, private), DirectoryID: directoryID, Original: path, SHA256: expected, MaxBytes: limit}
	var selectedReceipt *removalReceiptInput
	if authorizeReceipt != nil {
		receiptPath := proof.PrivatePath + "/receipt.json"
		raw, selected, err := s.SelectInput(ctx, receiptPath, 32*1024, InputPrivateState)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, selected.Close()) }()
		facts, err := selected.Facts()
		if err != nil || facts.NativeID != receiptID || contentDigest(raw) != contentDigest(receipt) {
			return errors.Join(ErrChanged, err)
		}
		anchor, err := s.AnchorRemovalReceipt(ctx, proof, selected, parent)
		if err != nil {
			return err
		}
		pin, err := selected.pin(s, receiptPath, 32*1024)
		if err != nil {
			return err
		}
		defer func() { returned = errors.Join(returned, pin.release()) }()
		selectedReceipt = &removalReceiptInput{pin: pin}
		if err := authorizeReceipt(proof, anchor); err != nil {
			return err
		}
		if err := selectedReceipt.check(ctx, quarantine, "receipt.json"); err != nil {
			return err
		}
	} else if authorize != nil {
		if err := authorize(proof); err != nil {
			return err
		}
	}
	if beforeMove != nil {
		if err := beforeMove(); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	actualDir, dirErr := quarantine.Stat(".")
	if publication != nil {
		if err := s.CheckPublication(ctx, *publication); err != nil {
			return err
		}
	}
	liveDir, liveErr := parent.Lstat(private)
	if dirErr != nil || liveErr != nil || redirected(liveDir) || !os.SameFile(actualDir, liveDir) {
		return ErrChanged
	}
	if err := renamePinnedNoReplace(parent, quarantine, name, "value"); err != nil {
		return err
	}
	if err := syncDirectory(quarantine); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if afterMove != nil {
		if err := afterMove(recoveryPath); err != nil {
			return err
		}
	}
	captured, capturedInfo, err := readRegularAt(quarantine, "value", limit)
	if err != nil || !os.SameFile(info, capturedInfo) || contentDigest(captured) != expected {
		if restoreErr := restoreCaptured(parent, quarantine, private, name); restoreErr != nil {
			return fmt.Errorf("%w; captured data preserved for inspection: %v", ErrChanged, restoreErr)
		}
		if err := finishRemovalDirectorySelected(parent, quarantine, private, selectedReceipt); err != nil {
			return err
		}
		return ErrChanged
	}
	if err := guardCapturedRemovalSelected(parent, quarantine, private, name, beforeDiscard, selectedReceipt); err != nil {
		return err
	}
	if err := quarantine.Remove("value"); err != nil {
		return err
	}
	if err := finishRemovalDirectorySelected(parent, quarantine, private, selectedReceipt); err != nil {
		return err
	}
	if _, err := parent.Lstat(name); err == nil {
		return ErrChanged
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RecoverRemovalProof touches only the directory and sidecar named by a
// caller's committed proof. It never adopts another recovery receipt.
func (s *Store) RecoverRemovalProof(ctx context.Context, proof RemovalProof, beforeDiscard ...func() error) error {
	return s.recoverRemovalPlatform(ctx, proof, beforeDiscard...)
}

func (s *Store) recoverRemovalPOSIX(ctx context.Context, proof RemovalProof, beforeDiscard ...func() error) error {
	return s.recoverRemovalPOSIXSelected(ctx, proof, nil, beforeDiscard...)
}

func (s *Store) recoverRemovalPOSIXSelected(ctx context.Context, proof RemovalProof, receipt *removalReceiptInput, beforeDiscard ...func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := mutationSupported(ctx); err != nil {
		return err
	}
	if err := ValidateRemovalProof(proof); err != nil {
		return err
	}
	if len(beforeDiscard) > 1 {
		return errors.New("at most one recovery content guard is supported")
	}
	var guard func() error
	if len(beforeDiscard) == 1 {
		guard = beforeDiscard[0]
	}
	parentKey, private := splitRelative(proof.PrivatePath)
	if receipt != nil {
		if err := s.fixedProbe("removal-before-parent", nil, private); err != nil {
			return err
		}
	}
	parent, _, err := s.parent(proof.PrivatePath, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	if receipt != nil {
		if err := s.fixedProbe("removal-parent-selected", parent, private); err != nil {
			return err
		}
		if err := receipt.use(ctx, func(_ *retainedInput) error { return receipt.checkParent(parent, private+".receipt.json") }); err != nil {
			return err
		}
	}
	verify := func(raw []byte) error {
		record, _, err := s.validateRemovalRecord(raw, parentKey)
		if err != nil {
			return err
		}
		if record.DirectoryID != proof.DirectoryID || record.Original != proof.Original || record.SHA256 != proof.SHA256 || record.MaxBytes != proof.MaxBytes {
			return errors.New("removal receipt differs from committed owner proof; preserved")
		}
		return nil
	}
	quarantine, err := openRemovalDirectory(parent, private)
	if errors.Is(err, fs.ErrNotExist) {
		raw, _, err := readRegularAt(parent, private+".receipt.json", 32*1024)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := verify(raw); err != nil {
			return err
		}
		if receipt != nil {
			if err := receipt.check(ctx, parent, private+".receipt.json"); err != nil {
				return err
			}
			if err := s.fixedProbe("removal-receipt-validated", parent, private); err != nil {
				return err
			}
		}
		return removeCompletedReceiptSelected(parent, private+".receipt.json", receipt)
	}
	if err != nil {
		return err
	}
	defer quarantine.Close()
	actual, err := removalDirectoryID(quarantine)
	if err != nil || actual != proof.DirectoryID {
		return errors.New("removal directory differs from committed owner proof; preserved")
	}
	receiptParent, receiptName := quarantine, "receipt.json"
	raw, _, err := readRegularAt(receiptParent, receiptName, 32*1024)
	if errors.Is(err, fs.ErrNotExist) {
		receiptParent, receiptName = parent, private+".receipt.json"
		raw, _, err = readRegularAt(receiptParent, receiptName, 32*1024)
	}
	if err != nil {
		return err
	}
	if err := verify(raw); err != nil {
		return err
	}
	if receipt != nil {
		if err := receipt.check(ctx, receiptParent, receiptName); err != nil {
			return err
		}
		if err := s.fixedProbe("removal-receipt-validated", parent, private); err != nil {
			return err
		}
	}
	return s.recoverRemovalGuardedSelected(parent, quarantine, parentKey, private, guard, receipt)
}

func guardCapturedRemovalSelected(parent, quarantine *os.Root, private, name string, guard func() error, receipt *removalReceiptInput) error {
	if guard == nil {
		return nil
	}
	if err := guard(); err != nil {
		if restoreErr := restoreCaptured(parent, quarantine, private, name); restoreErr != nil {
			return fmt.Errorf("%w; captured source preserved for recovery: %v", err, restoreErr)
		}
		if finishErr := finishRemovalDirectorySelected(parent, quarantine, private, receipt); finishErr != nil {
			return finishErr
		}
		return err
	}
	return nil
}

func restoreCaptured(parent, quarantine *os.Root, private, name string) error {
	expectedDir, err := quarantine.Stat(".")
	if err != nil {
		return err
	}
	liveDir, err := parent.Lstat(private)
	if err != nil || redirected(liveDir) || !os.SameFile(expectedDir, liveDir) {
		return errors.New("recovery directory moved; captured data preserved")
	}
	captured, err := quarantine.Lstat("value")
	if err != nil {
		return err
	}
	if !captured.Mode().IsRegular() || redirected(captured) {
		return errors.New("changed recovery entry requires manual inspection")
	}
	file, err := quarantine.OpenFile("value", os.O_RDONLY|nonblockingFlag(), 0)
	if err != nil {
		return err
	}
	opened, statErr := file.Stat()
	if statErr != nil || !os.SameFile(captured, opened) {
		file.Close()
		return ErrChanged
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := linkPinned(quarantine, parent, "value", name); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	public, err := parent.Lstat(name)
	if err != nil || redirected(public) || !os.SameFile(captured, public) {
		return errors.New("public name does not identify the captured recovery file")
	}
	// Preserve the restored name durably before discarding the captured alias.
	if err := syncDirectory(parent); err != nil {
		return err
	}
	live, err := quarantine.Lstat("value")
	if err != nil || !os.SameFile(captured, live) {
		return ErrChanged
	}
	if err := quarantine.Remove("value"); err != nil {
		return err
	}
	return syncDirectory(quarantine)
}

func finishRemovalDirectory(parent, quarantine *os.Root, name string) error {
	return finishRemovalDirectoryWithHook(parent, quarantine, name, nil)
}

func finishRemovalDirectoryWithHook(parent, quarantine *os.Root, name string, afterStep func(string) error) error {
	return finishRemovalDirectorySelectedHook(parent, quarantine, name, nil, afterStep)
}

func finishRemovalDirectorySelected(parent, quarantine *os.Root, name string, receipt *removalReceiptInput) error {
	return finishRemovalDirectorySelectedHook(parent, quarantine, name, receipt, nil)
}

func finishRemovalDirectorySelectedHook(parent, quarantine *os.Root, name string, selected *removalReceiptInput, afterStep func(string) error) error {
	entries, err := fs.ReadDir(quarantine.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "receipt.json" || !entry.Type().IsRegular() {
			return errors.New("unknown data in removal recovery directory; preserved")
		}
	}
	done := name + ".receipt.json"
	receipt, receiptInfo, err := readRegularAt(quarantine, "receipt.json", 32*1024)
	if err == nil {
		if selected != nil {
			if err := selected.check(context.Background(), quarantine, "receipt.json"); err != nil {
				return err
			}
		}
		if err := linkPinned(quarantine, parent, "receipt.json", done); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		outside, _, err := readRegularAt(parent, done, 32*1024)
		if err != nil || contentDigest(outside) != contentDigest(receipt) {
			return ErrChanged
		}
		if selected != nil {
			if err := selected.check(context.Background(), parent, done); err != nil {
				return err
			}
		}
		if err := syncDirectory(parent); err != nil {
			return err
		}
		if current, err := quarantine.Lstat("receipt.json"); err != nil || !os.SameFile(receiptInfo, current) {
			return ErrChanged
		}
		if selected != nil {
			if err := selected.remove(context.Background(), quarantine, "receipt.json"); err != nil {
				return err
			}
		} else if err := quarantine.Remove("receipt.json"); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	} else {
		if _, _, err := readRegularAt(parent, done, 32*1024); err != nil {
			return err
		}
	}
	if err := syncDirectory(quarantine); err != nil {
		return err
	}
	if afterStep != nil {
		if err := afterStep("receipt-durable"); err != nil {
			return err
		}
	}
	expectedDir, err := quarantine.Stat(".")
	if err != nil {
		return err
	}
	liveDir, err := parent.Lstat(name)
	if err != nil || redirected(liveDir) || !os.SameFile(expectedDir, liveDir) {
		return ErrChanged
	}
	if selected != nil {
		if err := selected.check(context.Background(), parent, done); err != nil {
			return err
		}
	}
	if err := parent.Remove(name); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if afterStep != nil {
		if err := afterStep("directory-removed"); err != nil {
			return err
		}
	}
	return removeCompletedReceiptSelected(parent, done, selected)
}

func removeCompletedReceipt(parent *os.Root, name string) error {
	return removeCompletedReceiptSelected(parent, name, nil)
}

func removeCompletedReceiptSelected(parent *os.Root, name string, selected *removalReceiptInput) error {
	if selected != nil {
		if err := selected.remove(context.Background(), parent, name); err != nil {
			return err
		}
		return syncDirectory(parent)
	}
	_, info, err := readRegularAt(parent, name, 32*1024)
	if err != nil {
		return err
	}
	current, err := parent.Lstat(name)
	if err != nil || !os.SameFile(info, current) {
		return ErrChanged
	}
	if err := parent.Remove(name); err != nil {
		return err
	}
	return syncDirectory(parent)
}

func openRemovalDirectory(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || redirected(info) {
		return nil, errors.New("unsafe removal recovery directory")
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, ErrChanged
	}
	return root, nil
}

// RecoverRemovals finishes only versioned, root-bound removal records under
// this exact parent. Unknown/modified recovery data is preserved and reported.
func (s *Store) RecoverRemovals(ctx context.Context, parentKey string) (int, error) {
	if err := mutationContext(ctx); err != nil {
		return 0, err
	}
	parent, _, err := s.parent(relativeJoin(parentKey, ".removal-parent-check"), false)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	entries, err := fs.ReadDir(parent.FS(), ".")
	if err != nil {
		return 0, err
	}
	if len(entries) > 10000 {
		return 0, errors.New("removal recovery directory exceeds bound")
	}
	recovered := 0
	processed := map[string]bool{}
	for _, entry := range entries {
		private := strings.TrimSuffix(entry.Name(), ".receipt.json")
		if !removalName.MatchString(private) || processed[private] {
			continue
		}
		// An empty recovery is a bounded read. Actual record recovery still
		// requires the platform's mutation capability before touching it.
		if err := mutationSupported(ctx); err != nil {
			return recovered, err
		}
		processed[private] = true
		if err := ctx.Err(); err != nil {
			return recovered, err
		}
		quarantine, err := openRemovalDirectory(parent, private)
		if errors.Is(err, fs.ErrNotExist) {
			raw, _, err := readRegularAt(parent, private+".receipt.json", 32*1024)
			if err != nil {
				return recovered, err
			}
			if _, _, err := s.validateRemovalRecord(raw, parentKey); err != nil {
				return recovered, err
			}
			if err := removeCompletedReceipt(parent, private+".receipt.json"); err != nil {
				return recovered, err
			}
			recovered++
			continue
		}
		if err != nil {
			return recovered, err
		}
		err = s.recoverRemoval(parent, quarantine, parentKey, private)
		quarantine.Close()
		if err != nil {
			return recovered, err
		}
		recovered++
	}
	return recovered, nil
}

func (s *Store) recoverRemoval(parent, quarantine *os.Root, parentKey, private string) error {
	return s.recoverRemovalGuarded(parent, quarantine, parentKey, private, nil)
}

func (s *Store) recoverRemovalGuarded(parent, quarantine *os.Root, parentKey, private string, beforeDiscard func() error) error {
	return s.recoverRemovalGuardedSelected(parent, quarantine, parentKey, private, beforeDiscard, nil)
}

func (s *Store) recoverRemovalGuardedSelected(parent, quarantine *os.Root, parentKey, private string, beforeDiscard func() error, receipt *removalReceiptInput) error {
	receiptParent, receiptName := quarantine, "receipt.json"
	raw, _, err := readRegularAt(receiptParent, receiptName, 32*1024)
	if errors.Is(err, fs.ErrNotExist) {
		receiptParent, receiptName = parent, private+".receipt.json"
		raw, _, err = readRegularAt(receiptParent, receiptName, 32*1024)
	}
	if receipt != nil {
		if err := receipt.check(context.Background(), receiptParent, receiptName); err != nil {
			return err
		}
	}
	if err != nil {
		return errors.New("invalid removal receipt; recovery data preserved")
	}
	record, name, err := s.validateRemovalRecord(raw, parentKey)
	if err != nil {
		return err
	}
	actualID, err := removalDirectoryID(quarantine)
	if err != nil || actualID != record.DirectoryID {
		return errors.New("removal recovery directory identity changed; data preserved")
	}
	entries, err := fs.ReadDir(quarantine.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "value" && entry.Name() != "receipt.json" {
			return errors.New("unknown removal recovery data; preserved")
		}
	}
	content, _, err := readRegularAt(quarantine, "value", record.MaxBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return finishRemovalDirectorySelected(parent, quarantine, private, receipt)
	}
	if err != nil || contentDigest(content) != record.SHA256 {
		if err := restoreCaptured(parent, quarantine, private, name); err != nil {
			return fmt.Errorf("%w; captured data preserved for inspection: %v", ErrChanged, err)
		}
		if err := finishRemovalDirectorySelected(parent, quarantine, private, receipt); err != nil {
			return err
		}
		return ErrChanged
	}
	if err := guardCapturedRemovalSelected(parent, quarantine, private, name, beforeDiscard, receipt); err != nil {
		return err
	}
	if err := quarantine.Remove("value"); err != nil {
		return err
	}
	return finishRemovalDirectorySelected(parent, quarantine, private, receipt)
}

func (s *Store) validateRemovalRecord(raw []byte, parentKey string) (removalRecord, string, error) {
	var record removalRecord
	if err := strictjson.DecodeFields(raw, &record, "format", "root_fingerprint", "original", "sha256", "max_bytes", "directory_id"); err != nil {
		return record, "", err
	}
	parts, err := components(record.Original)
	if err != nil {
		return record, "", err
	}
	originalParent, name := splitRelative(record.Original)
	if len(parts) == 0 || record.Format != "tenetora-go-removal-v1" || record.RootFingerprint != s.Fingerprint() || originalParent != parentKey || !removalDigest.MatchString(record.SHA256) || record.MaxBytes <= 0 || record.MaxBytes > 64*1024*1024 || !removalDirectoryPattern.MatchString(record.DirectoryID) {
		return record, "", errors.New("removal receipt ownership mismatch; data preserved")
	}
	return record, name, nil
}

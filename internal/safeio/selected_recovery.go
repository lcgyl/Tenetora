package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"reflect"
	"runtime"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const selectedRecoveryFormat = "tenetora-selected-output-recovery-v1"
const maxSelectedBackups = 8

var selectedTransactionName = lazypattern.New(`^txn-[0-9a-f]{32}$`)

type selectedRecovery struct {
	Status                                           string
	Required, RecoveredPrevious, Retained, Committed bool
	Paths                                            []string
}
type selectedBucketRecord struct {
	Format      string `json:"format"`
	Root        string `json:"root"`
	ParentID    string `json:"parent_id"`
	DirectoryID string `json:"directory_id"`
	Name        string `json:"name"`
}
type selectedTransactionRecord struct {
	Format       string `json:"format"`
	Root         string `json:"root"`
	ParentID     string `json:"parent_id"`
	DirectoryID  string `json:"directory_id"`
	Name         string `json:"name"`
	Limit        int64  `json:"limit"`
	PreviousID   string `json:"previous_id"`
	PreviousSHA  string `json:"previous_sha256"`
	PreviousMode uint32 `json:"previous_mode"`
	CandidateID  string `json:"candidate_id"`
	CandidateSHA string `json:"candidate_sha256"`
}
type selectedSettlement struct {
	Format    string `json:"format"`
	RecordSHA string `json:"record_sha256"`
	Status    string `json:"status"`
}
type selectedBucket struct {
	owner    *SelectedFile
	name     string
	root     *os.Root
	info     fs.FileInfo
	lock     *os.File
	lockInfo fs.FileInfo
	release  func() error
}

func mergeSelectedRecovery(result *SelectedFileResult, recovery selectedRecovery) {
	result.OperationCommitted = result.OperationCommitted || recovery.Committed
	if recovery.Status != "" {
		result.RecoveryStatus = recovery.Status
	}
	result.RecoveryRequired = result.RecoveryRequired || recovery.Required
	result.RecoveredPrevious = result.RecoveredPrevious || recovery.RecoveredPrevious
	result.BackupRetained = result.BackupRetained || recovery.Retained
	for _, path := range recovery.Paths {
		found := false
		for _, old := range result.RecoveryPaths {
			if old == path {
				found = true
			}
		}
		if !found {
			result.RecoveryPaths = append(result.RecoveryPaths, path)
		}
	}
}
func selectedPrivate(info fs.FileInfo, mode fs.FileMode) error {
	if info == nil || info.Mode().Perm() != mode {
		return errors.New("selected recovery storage is not private")
	}
	if runtime.GOOS == "windows" {
		return errors.New("selected recovery private-owner backend unavailable")
	}
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer && !value.IsNil() {
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return errors.New("selected recovery owner metadata unavailable")
	}
	uid := value.FieldByName("Uid")
	if !uid.IsValid() || !uid.CanUint() || uid.Uint() != uint64(os.Getuid()) {
		return errors.New("selected recovery owner changed")
	}
	return nil
}
func privateSelectedDirectory(parent *os.Root, name string) (*os.Root, fs.FileInfo, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() || redirected(info) {
		return nil, nil, ErrChanged
	}
	if err := selectedPrivate(info, 0700); err != nil {
		return nil, nil, err
	}
	directory, err := parent.OpenRoot(name)
	if err != nil {
		return nil, nil, err
	}
	opened, err := directory.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		directory.Close()
		return nil, nil, ErrChanged
	}
	return directory, opened, nil
}
func selectedWriteNew(root *os.Root, name string, raw []byte) error {
	// Settlement retains the original no-context cancellation range.
	file, err := createPrivateFile(context.Background(), root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	count, err := file.Write(raw)
	if err == nil && count != len(raw) {
		err = errors.New("selected recovery record short write")
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return syncDirectory(root)
}
func (f *SelectedFile) recoveryBucketName() string {
	return ".tenetora-selected-" + contentDigest([]byte(f.name))
}
func (f *SelectedFile) openSelectedBucket(ctx context.Context, create bool) (*selectedBucket, error) {
	if err := f.checkParent(); err != nil {
		return nil, err
	}
	name := f.recoveryBucketName()
	created := false
	var root *os.Root
	if _, err := f.store.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil, nil
		}
		if root, err = createPrivateDirectory(ctx, f.store.root, name); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		} else if err == nil {
			created = true
		}
	} else if err != nil {
		return nil, err
	}
	var info fs.FileInfo
	var err error
	if root == nil {
		root, info, err = privateSelectedDirectory(f.store.root, name)
	} else {
		info, err = root.Stat(".")
		if err == nil {
			err = selectedPrivate(info, 0700)
		}
		if err == nil {
			err = checkCreatedDirectory(f.store.root, name, root)
		}
		if err != nil {
			root.Close()
		}
	}
	if err != nil {
		return nil, err
	}
	bucket := &selectedBucket{owner: f, name: name, root: root, info: info}
	failure := func(err error) (*selectedBucket, error) { bucket.close(); return nil, err }
	parentID, err := removalDirectoryID(f.store.root)
	if err != nil {
		return failure(err)
	}
	directoryID, err := removalDirectoryID(root)
	if err != nil {
		return failure(err)
	}
	expected := selectedBucketRecord{selectedRecoveryFormat, f.store.Fingerprint(), parentID, directoryID, f.name}
	if created {
		raw, _ := json.Marshal(expected)
		if err = selectedWriteNew(root, "index.json", raw); err != nil {
			return failure(err)
		}
		if err = selectedWriteNew(root, ".lock", nil); err != nil {
			return failure(err)
		}
		if err = syncDirectory(f.store.root); err != nil {
			return failure(err)
		}
	}
	raw, indexInfo, err := readRegularAt(root, "index.json", 32768)
	if err != nil || selectedPrivate(indexInfo, 0600) != nil {
		return failure(errors.New("unknown selected recovery storage preserved"))
	}
	var record selectedBucketRecord
	if strictjson.DecodeFields(raw, &record, "format", "root", "parent_id", "directory_id", "name") != nil || record != expected {
		return failure(errors.New("selected recovery storage identity differs; preserved"))
	}
	lock, err := root.Open(".lock")
	if err != nil {
		return failure(err)
	}
	lockInfo, err := lock.Stat()
	if err != nil || selectedPrivate(lockInfo, 0600) != nil {
		lock.Close()
		return failure(errors.New("selected recovery lock is not private"))
	}
	bucket.lock, bucket.lockInfo = lock, lockInfo
	release, err := f.store.LockExisting(ctx, name+"/.lock")
	if err != nil {
		return failure(err)
	}
	bucket.release = release
	if err = bucket.check(ctx); err != nil {
		return failure(err)
	}
	return bucket, nil
}
func (b *selectedBucket) close() error {
	if b == nil {
		return nil
	}
	var err error
	if b.release != nil {
		err = b.release()
		b.release = nil
	}
	if b.lock != nil {
		err = errors.Join(err, b.lock.Close())
		b.lock = nil
	}
	if b.root != nil {
		err = errors.Join(err, b.root.Close())
		b.root = nil
	}
	return err
}
func (b *selectedBucket) check(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := b.owner.checkParent(); err != nil {
		return err
	}
	return b.checkPinned(ctx)
}

// Recovery restores only into the original pinned directory, even when its
// public name moved; it never populates a foreign replacement directory.
func (b *selectedBucket) checkPinned(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	info, err := b.owner.store.root.Lstat(b.name)
	if err != nil || !os.SameFile(info, b.info) || selectedPrivate(info, 0700) != nil {
		return ErrChanged
	}
	if b.lock != nil {
		info, err := b.root.Lstat(".lock")
		if err != nil || !os.SameFile(info, b.lockInfo) || selectedPrivate(info, 0600) != nil {
			return ErrChanged
		}
		opened, err := b.lock.Stat()
		if err != nil || !os.SameFile(opened, b.lockInfo) || selectedPrivate(opened, 0600) != nil {
			return ErrChanged
		}
	}
	return nil
}
func (f *SelectedFile) refreshSelectedInput() error {
	if f.input != nil {
		f.input.Close()
		f.input = nil
	}
	fresh, err := f.store.SelectFileBasename(f.name, f.limit)
	if err != nil {
		return err
	}
	f.input, f.inputBytes, f.present = fresh.input, fresh.inputBytes, fresh.present
	fresh.input = nil
	fresh.Close()
	return nil
}

// Selection remains read-only. Publish is the explicit mutating boundary and
// may first restore a previous interrupted operation, reported in its result.
func (f *SelectedFile) recoverSelected(ctx context.Context) (result selectedRecovery, returned error) {
	bucket, err := f.openSelectedBucket(ctx, false)
	if err != nil {
		result.Required = true
		result.Paths = []string{f.recoveryBucketName()}
		return result, err
	}
	if bucket == nil {
		return result, nil
	}
	defer func() { returned = errors.Join(returned, bucket.close()) }()
	return bucket.recover(ctx)
}
func (b *selectedBucket) transactions() ([]string, error) {
	entries, err := fs.ReadDir(b.root.FS(), ".")
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		if entry.Name() == "index.json" || entry.Name() == ".lock" {
			continue
		}
		if !selectedTransactionName.MatchString(entry.Name()) || !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("unknown selected recovery entries preserved")
		}
		names = append(names, entry.Name())
		if len(names) > maxSelectedBackups {
			return nil, errors.New("selected recovery storage exceeds bound; preserved")
		}
	}
	return names, nil
}
func (b *selectedBucket) readTransaction(name string) (*os.Root, selectedTransactionRecord, []byte, error) {
	root, _, err := privateSelectedDirectory(b.root, name)
	if err != nil {
		return nil, selectedTransactionRecord{}, nil, err
	}
	fail := func(err error) (*os.Root, selectedTransactionRecord, []byte, error) {
		root.Close()
		return nil, selectedTransactionRecord{}, nil, err
	}
	raw, info, err := readRegularAt(root, "record.json", 32768)
	if err != nil || selectedPrivate(info, 0600) != nil {
		return fail(errors.New("incomplete or unknown selected recovery record preserved"))
	}
	var record selectedTransactionRecord
	if err := strictjson.DecodeFields(raw, &record, "format", "root", "parent_id", "directory_id", "name", "limit", "previous_id", "previous_sha256", "previous_mode", "candidate_id", "candidate_sha256"); err != nil {
		return fail(err)
	}
	parentID, err := removalDirectoryID(b.owner.store.root)
	if err != nil {
		return fail(err)
	}
	dirID, err := removalDirectoryID(root)
	if err != nil {
		return fail(err)
	}
	if record.Format != selectedRecoveryFormat || record.Root != b.owner.store.Fingerprint() || record.ParentID != parentID || record.DirectoryID != dirID || record.Name != b.owner.name || record.Limit < 1 || record.Limit > 64*1024*1024 || !removalDirectoryPattern.MatchString(record.PreviousID) || !removalDirectoryPattern.MatchString(record.CandidateID) || !removalDigest.MatchString(record.PreviousSHA) || !removalDigest.MatchString(record.CandidateSHA) || record.PreviousMode > 0777 {
		return fail(errors.New("selected recovery record binding differs; preserved"))
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return fail(err)
	}
	for _, entry := range entries {
		if entry.Name() != "record.json" && entry.Name() != "previous" && entry.Name() != "next" && entry.Name() != "settled.json" {
			return fail(errors.New("unknown selected transaction data preserved"))
		}
	}
	return root, record, raw, nil
}
func selectedSettle(root *os.Root, raw []byte, status string) error {
	record := selectedSettlement{selectedRecoveryFormat, contentDigest(raw), status}
	data, _ := json.Marshal(record)
	if err := selectedWriteNew(root, "settled.json", data); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	current, info, err := readRegularAt(root, "settled.json", 32768)
	if err != nil || selectedPrivate(info, 0600) != nil {
		return ErrChanged
	}
	var observed selectedSettlement
	if strictjson.DecodeFields(current, &observed, "format", "record_sha256", "status") != nil || observed != record {
		return ErrChanged
	}
	return nil
}
func selectedSettlementStatus(root *os.Root, raw []byte) (string, error) {
	data, info, err := readRegularAt(root, "settled.json", 32768)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil || selectedPrivate(info, 0600) != nil {
		return "", ErrChanged
	}
	var value selectedSettlement
	if strictjson.DecodeFields(data, &value, "format", "record_sha256", "status") != nil || value.Format != selectedRecoveryFormat || value.RecordSHA != contentDigest(raw) || (value.Status != "committed" && value.Status != "restored" && value.Status != "aborted") {
		return "", ErrChanged
	}
	return value.Status, nil
}
func (b *selectedBucket) recover(ctx context.Context) (result selectedRecovery, returned error) {
	defer func() {
		if returned != nil {
			result.Required = true
			if result.Status == "" {
				result.Status = "recovery-unconfirmed"
			}
			if len(result.Paths) == 0 {
				result.Paths = []string{b.name}
			}
		}
	}()
	names, err := b.transactions()
	if err != nil {
		result.Required = true
		result.Status = "unknown-recovery-preserved"
		result.Paths = []string{b.name}
		return result, err
	}
	result.Retained = len(names) > 0
	for _, name := range names {
		if err = b.check(ctx); err != nil {
			return result, err
		}
		transaction, record, raw, err := b.readTransaction(name)
		path := b.name + "/" + name
		if err != nil {
			result.Required = true
			result.Paths = append(result.Paths, path)
			return result, err
		}
		status, err := selectedSettlementStatus(transaction, raw)
		if err != nil {
			transaction.Close()
			result.Required = true
			result.Paths = append(result.Paths, path)
			return result, err
		}
		if status != "" {
			result.Retained = true
			result.Paths = append(result.Paths, path)
			transaction.Close()
			continue
		}
		_, previousErr := transaction.Lstat("previous")
		if errors.Is(previousErr, fs.ErrNotExist) {
			err = b.owner.selectedTransition("recovery-abort-settlement")
			if err == nil {
				err = selectedSettle(transaction, raw, "aborted")
			}
			transaction.Close()
			result.Retained = true
			result.Paths = append(result.Paths, path)
			if err != nil {
				return result, err
			}
			continue
		}
		if previousErr != nil {
			transaction.Close()
			return result, previousErr
		}
		public, publicErr := b.owner.store.root.Lstat(b.owner.name)
		if errors.Is(publicErr, fs.ErrNotExist) {
			restored, restoreErr := b.restorePrevious(ctx, transaction, raw, "recovery", b.check)
			err = restoreErr
			transaction.Close()
			result.restoreFeedback(restored, err, "restored-previous")
			result.Retained = true
			result.Paths = append(result.Paths, path)
			if err != nil {
				return result, err
			}
			continue
		}
		publicID, idErr := selectedInfoID(public)
		if publicErr == nil && idErr == nil && publicID == record.CandidateID {
			candidate, info, cErr := readRegularAt(b.owner.store.root, b.owner.name, record.Limit)
			previous, pInfo, pErr := readRegularAt(transaction, "previous", record.Limit)
			previousID, pIDErr := selectedInfoID(pInfo)
			if cErr == nil && info.Mode().Perm() == 0600 && contentDigest(candidate) == record.CandidateSHA && pErr == nil && pIDErr == nil && previousID == record.PreviousID && pInfo.Mode().Perm() == fs.FileMode(record.PreviousMode) && contentDigest(previous) == record.PreviousSHA {
				err = b.owner.selectedTransition("recovery-commit-settlement")
				if err == nil {
					err = selectedSettle(transaction, raw, "committed")
				}
				transaction.Close()
				result.Retained = true
				result.Status = "recovered-committed"
				result.Paths = append(result.Paths, path)
				if err != nil {
					result.Required = true
					result.Status = "recovered-committed-unconfirmed"
					return result, err
				}
				continue
			}
		}
		transaction.Close()
		result.Required = true
		result.Retained = true
		result.Status = "conflict-retained"
		result.Paths = append(result.Paths, path)
		return result, errors.New("selected output recovery conflicts with occupied public name; all versions retained")
	}
	return result, b.check(ctx)
}
func (f *SelectedFile) replaceSelected(ctx context.Context, temporary string, created fs.FileInfo, content []byte) (result selectedRecovery, returned error) {
	bucket, err := f.openSelectedBucket(ctx, true)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, bucket.close()) }()
	recovered, err := bucket.recover(ctx)
	result = recovered
	if err != nil {
		return result, err
	}
	names, err := bucket.transactions()
	if err != nil {
		return result, err
	}
	if len(names) >= maxSelectedBackups {
		result.Required = true
		result.Status = "retained-backup-limit"
		return result, errors.New("selected output retained backup limit reached; preserve or remove reviewed private backups before replacing again")
	}
	if err = f.checkInput(); err != nil {
		return result, err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return result, err
	}
	name := "txn-" + hex.EncodeToString(nonce[:])
	transaction, err := createPrivateDirectory(ctx, bucket.root, name)
	if err != nil {
		return result, err
	}
	defer transaction.Close()
	transactionInfo, err := transaction.Stat(".")
	if err == nil {
		err = selectedPrivate(transactionInfo, 0700)
	}
	if err == nil {
		err = checkCreatedDirectory(bucket.root, name, transaction)
	}
	if err != nil {
		return result, err
	}
	path := bucket.name + "/" + name
	candidateID, err := publicationFileID(created)
	if err != nil {
		return result, err
	}
	previousID, err := publicationFileID(f.input.info)
	if err != nil {
		return result, err
	}
	parentID, err := removalDirectoryID(f.store.root)
	if err != nil {
		return result, err
	}
	dirID, err := removalDirectoryID(transaction)
	if err != nil {
		return result, err
	}
	if err = renamePinnedNoReplace(f.store.root, transaction, temporary, "next"); err != nil {
		return result, err
	}
	record := selectedTransactionRecord{selectedRecoveryFormat, f.store.Fingerprint(), parentID, dirID, f.name, f.limit, previousID, contentDigest(f.inputBytes), uint32(f.input.info.Mode().Perm()), candidateID, contentDigest(content)}
	raw, _ := json.Marshal(record)
	checkTransaction := func() error {
		named, e := bucket.root.Lstat(name)
		opened, oerr := transaction.Stat(".")
		if e != nil || oerr != nil || !os.SameFile(named, opened) || selectedPrivate(named, 0700) != nil {
			return ErrChanged
		}
		return nil
	}
	if err = selectedWriteNew(transaction, "record.json", raw); err != nil {
		return result, err
	}
	if err = errors.Join(syncDirectory(bucket.root), syncDirectory(f.store.root)); err != nil {
		return result, err
	}
	result.Retained = true
	result.Paths = append(result.Paths, path)
	if f.transition != nil {
		if err = f.transition("prepared"); err != nil {
			return result, err
		}
	}
	if err = bucket.check(ctx); err != nil {
		return result, err
	}
	if err = checkTransaction(); err != nil {
		result.Required = true
		return result, err
	}
	if err = f.checkInput(); err != nil {
		return result, err
	}
	if f.latePublication != nil {
		if err = f.latePublication(); err != nil {
			return result, err
		}
	}
	if err = renamePinnedNoReplace(f.store.root, transaction, f.name, "previous"); err != nil {
		return result, err
	}
	restore := func(cause error) error {
		restored, restoreErr := bucket.restorePrevious(context.Background(), transaction, raw, "conflict", bucket.checkPinned)
		err = restoreErr
		result.restoreFeedback(restored, err, "conflict-restored")
		return errors.Join(cause, err)
	}
	if err = errors.Join(syncDirectory(transaction), syncDirectory(f.store.root)); err != nil {
		return result, restore(err)
	}
	if f.transition != nil {
		if err = f.transition("captured"); err != nil {
			return result, restore(err)
		}
	}
	captured, capturedInfo, err := readRegularAt(transaction, "previous", f.limit)
	if err != nil || !os.SameFile(capturedInfo, f.input.info) || capturedInfo.Mode().Perm() != f.input.info.Mode().Perm() || !bytes.Equal(captured, f.inputBytes) {
		return result, restore(ErrChanged)
	}
	if err = bucket.check(ctx); err != nil {
		return result, restore(err)
	}
	if err = checkTransaction(); err != nil {
		return result, restore(err)
	}
	if err = linkPinned(transaction, f.store.root, "next", f.name); err != nil {
		return result, restore(err)
	}
	// Complete-file publication is atomic; the public name had an intentional
	// capture interval. Keep both inode aliases rather than deleting data a
	// concurrent writer might still modify through an already-open descriptor.
	result.Committed = true
	result.Status = "backup-retained"
	if err = syncDirectory(f.store.root); err != nil {
		result.Required = true
		return result, err
	}
	if f.transition != nil {
		if err = f.transition("published"); err != nil {
			result.Required = true
			return result, err
		}
	}
	if err = selectedSettle(transaction, raw, "committed"); err != nil {
		result.Required = true
		return result, err
	}
	if f.transition != nil {
		if err = f.transition("settled"); err != nil {
			return result, err
		}
	}
	return result, bucket.check(ctx)
}

// A successful rename and confirmed durable settlement are separate facts.
// Both recovery entry points use the same phase contract and preserve old
// bytes whenever a public occupant, cancellation or finalization error wins.
func (b *selectedBucket) restorePrevious(ctx context.Context, transaction *os.Root, raw []byte, stage string, check func(context.Context) error) (restored bool, err error) {
	if err = b.owner.selectedTransition(stage + "-restore-ready"); err != nil {
		return false, err
	}
	if err = check(ctx); err != nil {
		return false, err
	}
	if err = renamePinnedNoReplace(transaction, b.owner.store.root, "previous", b.owner.name); err != nil {
		return false, err
	}
	restored = true
	if err = b.owner.selectedTransition(stage + "-restored"); err != nil {
		return restored, err
	}
	if err = errors.Join(syncDirectory(transaction), syncDirectory(b.owner.store.root)); err != nil {
		return restored, err
	}
	return restored, selectedSettle(transaction, raw, "restored")
}

func (r *selectedRecovery) restoreFeedback(restored bool, err error, success string) {
	r.RecoveredPrevious = r.RecoveredPrevious || restored
	r.Required = r.Required || err != nil
	switch {
	case err == nil:
		r.Status = success
	case restored:
		r.Status = success + "-unconfirmed"
	case success == "conflict-restored":
		r.Status = "conflict-retained"
	default:
		r.Status = "restore-retained"
	}
}

func (f *SelectedFile) selectedTransition(stage string) error {
	if f.transition != nil {
		return f.transition(stage)
	}
	return nil
}

func selectedInfoID(info fs.FileInfo) (string, error) {
	if info == nil {
		return "", ErrChanged
	}
	return publicationFileID(info)
}

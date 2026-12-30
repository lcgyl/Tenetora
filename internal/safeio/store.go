// Package safeio confines governance I/O to an explicitly chosen project root.
// Directory handles remain pinned across renames. Owned governance paths do
// not follow symlinks, and atomic replacement never truncates the old file.
package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type Store struct {
	fixedTransition func(string, *os.Root, string) error
	root            *os.Root
	path            string
	inputLifetime   sync.RWMutex
	inputClosed     bool
	inputRoot       *inputRootWitness
	inputSharing    bool
	sceneOwner      *PrivateTemp
	scenePrefix     string
}

// Open canonicalizes the user-selected root, then confines all descendant I/O.
// Selecting a root via a symlink is allowed; redirected governance descendants
// are rejected. State files cannot change the selected root or its identity.
func Open(path string) (*Store, error) { return openStore(path, false) }

// OpenInput selects the same canonical root for bounded input readers. On
// Windows it can coexist with a creator retaining DELETE access. It grants
// neither ownership nor publication/cleanup authority; every existing input
// purpose, namespace, native identity and content fence still applies.
func OpenInput(path string) (*Store, error) { return openStore(path, true) }

func openStore(path string, inputSharing bool) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	root, err := openStoreRoot(canonical, inputSharing)
	if err != nil {
		return nil, err
	}
	return &Store{root: root, path: canonical, inputSharing: inputSharing}, nil
}

func (s *Store) Close() error {
	s.inputLifetime.Lock()
	defer s.inputLifetime.Unlock()
	s.inputClosed = true
	var witnessErr error
	if s.inputRoot != nil {
		witnessErr = s.inputRoot.close()
		s.inputRoot = nil
	}
	return errors.Join(s.root.Close(), witnessErr)
}

// Path is the explicitly selected canonical root, for bounded Git checks.
func (s *Store) Path() string { return s.path }

func (s *Store) Fingerprint() string {
	sum := sha256.Sum256([]byte(s.path))
	return hex.EncodeToString(sum[:])
}

// EntryKind inspects one entry without following redirected governance paths.
func (s *Store) EntryKind(path string) (gateReturned0 fs.FileMode, gateReturnedError error) {
	directory, name, err := s.readParent(path)
	if err != nil {
		return 0, err
	}
	defer directory.Close()
	releaseGate, gateErr := fixedReadGate(directory, name)
	if gateErr != nil {
		return 0, gateErr
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, releaseGate()) }()

	info, err := directory.Lstat(name)
	if err != nil {
		return 0, err
	}
	if redirected(info) || !info.Mode().IsRegular() && !info.IsDir() {
		return 0, errors.New("unsafe governance entry")
	}
	return info.Mode(), nil
}

// ReadLink hashes the link itself for source subjects; it does not load the
// target. State readers continue to use ReadFile, which rejects links.
func (s *Store) ReadLink(path string) (gateReturned0 string, gateReturnedError error) {
	directory, name, err := s.readParent(path)
	if err != nil {
		return "", err
	}
	defer directory.Close()
	releaseGate, gateErr := fixedReadGate(directory, name)
	if gateErr != nil {
		return "", gateErr
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, releaseGate()) }()

	info, err := directory.Lstat(name)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", errors.New("source link changed type")
	}
	return directory.Readlink(name)
}

func (s *Store) SourceKind(path string) (gateReturned0 fs.FileMode, gateReturnedError error) {
	directory, name, err := s.readParent(path)
	if err != nil {
		return 0, err
	}
	defer directory.Close()
	releaseGate, gateErr := fixedReadGate(directory, name)
	if gateErr != nil {
		return 0, gateErr
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, releaseGate()) }()

	info, err := directory.Lstat(name)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		return 0, errors.New("unsupported source entry type")
	}
	return info.Mode(), nil
}

// ReadSource selects the mode and bytes under the same parent and read gate.
// A link contributes its link text, and its target is never opened.
func (s *Store) ReadSource(ctx context.Context, path string, limit int64) (fs.FileMode, []byte, error) {
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	if limit <= 0 || limit > 64*1024*1024 {
		return 0, nil, errors.New("invalid source read limit")
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	directory, name, err := s.readParent(path)
	if err != nil {
		return 0, nil, err
	}
	defer directory.Close()
	return readSourceAt(ctx, directory, name, limit)
}

// SourceReader reuses the selected ancestor handles for consecutive files
// in one source observation. It is owned by one caller and must be closed.
type SourceReader struct {
	nativeDirectory  *os.File
	nativeRoot       *os.File
	nativeMarkers    nativeSourceMarkerCache
	store            *Store
	parent           string
	directories      []sourceDirectory
	batch            bool
	releaseGate      func() error
	gateContext      context.Context
	gateUntil        time.Time
	gateReads        int
	fingerprint      bool
	ancestorReads    int
	ancestorUntil    time.Time
	ancestorEpochs   [maxSourceParents]uint32
	ancestorFallback bool
	leafEpoch        uint32
}

const maxSourceParents = 16

type sourceDirectory struct {
	native *os.File
	name   string
	root   *os.Root
	info   fs.FileInfo
}

// SourceReader starts a source observation on the pinned Store root.
func (s *Store) SourceReader() *SourceReader {
	return &SourceReader{store: s}
}

// BatchedSourceReader may retain one POSIX directory read gate between
// consecutive leaf reads. Use it for an uninterrupted read-only scan.
// The single caller must finish or close the reader before other storage work.
func (s *Store) BatchedSourceReader() *SourceReader {
	return &SourceReader{store: s, batch: runtime.GOOS == "darwin" || runtime.GOOS == "linux"}
}

// FingerprintSourceReader validates APFS ancestor generations in bounded
// batches. The caller must discard the observation if Read or Finish fails.
func (s *Store) FingerprintSourceReader() *SourceReader {
	reader := s.BatchedSourceReader()
	reader.fingerprint = runtime.GOOS == "darwin"
	return reader
}

func (r *SourceReader) closeGate() (returned error) {
	if r.nativeDirectory != nil {
		returned = mergeCompletion(returned, r.nativeDirectory.Close())
		r.nativeDirectory = nil
	}
	if r.releaseGate != nil {
		returned = mergeCompletion(returned, r.releaseGate())
		r.releaseGate = nil
		r.gateContext = nil
	}
	return returned
}

func (r *SourceReader) Close() (returned error) {
	returned = r.closeGate()
	if r.nativeRoot != nil {
		returned = mergeCompletion(returned, r.nativeRoot.Close())
		r.nativeRoot = nil
	}
	r.nativeMarkers = nativeSourceMarkerCache{}
	r.ancestorUntil = time.Time{}
	r.ancestorFallback = false
	r.leafEpoch = 0
	for i := len(r.directories) - 1; i >= 0; i-- {
		returned = mergeCompletion(returned, r.directories[i].root.Close())
		if r.directories[i].native != nil {
			returned = mergeCompletion(returned, r.directories[i].native.Close())
		}
	}
	r.directories = r.directories[:0]
	r.parent = ""
	return returned
}

// Finish verifies the last selected parent and reports all owned releases.
func (r *SourceReader) Finish(ctx context.Context) error {
	return mergeCompletion(r.finishAncestorBatch(ctx), r.Close())
}

// checkParent revalidates the complete observed path from the pinned Store
// root. Holding these handles makes each actual read local to the directory
// selected before the checks even if a concurrent rename is later undone.
func (r *SourceReader) checkParent(ctx context.Context) error {
	parent := r.store.root
	native := r.nativeRoot
	for _, selected := range r.directories {
		if err := publicationReadContextError(ctx); err != nil {
			return err
		}
		checked, err := checkNativeSourceParent(native, selected.name, selected.info)
		if err != nil {
			return err
		}
		if !checked {
			live, err := parent.Lstat(selected.name)
			if err != nil || !live.IsDir() || redirected(live) || !os.SameFile(selected.info, live) {
				return ErrChanged
			}
		}
		parent, native = selected.root, selected.native
	}
	return publicationReadContextError(ctx)
}

func (r *SourceReader) selectParent(ctx context.Context, parent string, parts []string) error {
	if parent == r.parent && !r.ancestorUntil.IsZero() && time.Now().Before(r.ancestorUntil) {
		return publicationReadContextError(ctx)
	}
	if err := r.finishAncestorBatch(ctx); err != nil {
		return err
	}
	if parent == r.parent {
		return nil
	}
	if err := r.Close(); err != nil {
		return err
	}
	if r.batch && nativeSourceReadSupported() {
		r.nativeRoot, _ = r.store.root.Open(".")
	}
	current := r.store.root
	for _, name := range parts {
		if err := publicationReadContextError(ctx); err != nil {
			return err
		}
		info, err := current.Lstat(name)
		if err != nil {
			return fmt.Errorf("governance directory: %w", err)
		}
		if !info.IsDir() || redirected(info) {
			return errors.New("unsafe or missing governance directory")
		}
		next, err := r.store.openInputDirectory(current, name)
		if err != nil {
			// There was an entry before the no-follow open.
			if errors.Is(err, fs.ErrNotExist) {
				return ErrChanged
			}
			return err
		}
		actual, err := next.Stat(".")
		if err != nil || !os.SameFile(info, actual) {
			next.Close()
			return ErrChanged
		}
		value := sourceDirectory{name: name, root: next, info: actual}
		if r.nativeRoot != nil {
			value.native, _ = next.Open(".")
		}
		r.directories = append(r.directories, value)
		current = next
	}
	r.parent = parent
	return r.checkParent(ctx)
}

// Read uses the same per-leaf gates and identity checks as Store.ReadSource.
func (r *SourceReader) Read(ctx context.Context, path string, limit int64) (fs.FileMode, []byte, error) {
	if limit <= 0 || limit > 64*1024*1024 {
		return 0, nil, mergeCompletion(errors.New("invalid source read limit"), r.closeGate())
	}
	var nameParts [maxSourceParents + 1]string
	parts, err := componentsInto(path, nameParts[:0])
	if err != nil {
		return 0, nil, mergeCompletion(err, r.closeGate())
	}
	ctx, endRead := publicationReadContext(ctx)
	defer endRead()
	// Keep handle use bounded independently of the permitted path depth.
	if len(parts)-1 > maxSourceParents {
		if err := r.finishAncestorBatch(ctx); err != nil {
			return 0, nil, mergeCompletion(err, r.Close())
		}
		if err := r.Close(); err != nil {
			return 0, nil, err
		}
		return r.store.ReadSource(ctx, path, limit)
	}
	name := parts[len(parts)-1]
	parent := path[:max(0, strings.LastIndexByte(path, '/'))]
	if err := r.selectParent(ctx, parent, parts[:len(parts)-1]); err != nil {
		return 0, nil, mergeCompletion(err, r.Close())
	}
	directory := r.store.root
	if count := len(r.directories); count > 0 {
		directory = r.directories[count-1].root
	}
	if r.fingerprint && r.ancestorUntil.IsZero() && !r.ancestorFallback && len(r.directories) > 0 {
		if err := r.beginAncestorBatch(ctx); err != nil {
			return 0, nil, mergeCompletion(err, r.Close())
		}
	}
	mode, raw, err := r.readSourceAt(ctx, directory, name, limit)
	if !r.ancestorUntil.IsZero() {
		r.ancestorReads++
		if err == nil && r.ancestorReads < sourceGateReadLimit && time.Now().Before(r.ancestorUntil) {
			return mode, raw, nil
		}
	}
	if parentErr := r.finishAncestorBatch(ctx); parentErr != nil {
		return 0, nil, mergeCompletion(err, parentErr, r.closeGate())
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		err = mergeCompletion(err, r.closeGate())
	}
	return mode, raw, err
}

func (r *SourceReader) ancestorFile(index int) *os.File {
	if index == 0 {
		return r.nativeRoot
	}
	return r.directories[index-1].native
}

func (r *SourceReader) beginAncestorBatch(ctx context.Context) error {
	for i := range r.directories {
		epoch, ok := sourceAncestorEpoch(r.ancestorFile(i), true)
		if !ok {
			r.ancestorFallback = true
			return nil
		}
		r.ancestorEpochs[i] = epoch
	}
	if err := r.checkParent(ctx); err != nil {
		return err
	}
	leaf := r.directories[len(r.directories)-1].native
	r.leafEpoch = r.nativeMarkers.verifiedLeafEpoch(ctx, leaf)
	r.ancestorReads = 0
	r.ancestorUntil = time.Now().Add(sourceGateRenewal)
	return nil
}

func (r *SourceReader) finishAncestorBatch(ctx context.Context) error {
	if err := r.checkParent(ctx); err != nil {
		return err
	}
	if !r.ancestorUntil.IsZero() {
		for i := range r.directories {
			epoch, ok := sourceAncestorEpoch(r.ancestorFile(i), false)
			if !ok || epoch != r.ancestorEpochs[i] {
				return ErrChanged
			}
		}
		if r.leafEpoch != 0 {
			leaf := r.directories[len(r.directories)-1].native
			epoch, ok := sourceAncestorEpoch(leaf, false)
			if !ok || epoch != r.leafEpoch {
				return ErrChanged
			}
		}
		r.leafEpoch = 0
		r.ancestorUntil = time.Time{}
	}
	return publicationReadContextError(ctx)
}

const sourceGateReadLimit = 64
const sourceGateRenewal = 25 * time.Millisecond

func (r *SourceReader) readSourceAt(ctx context.Context, directory *os.Root, name string, limit int64) (returnedMode fs.FileMode, returnedBytes []byte, returned error) {
	// Publication checker contexts borrow an exclusive, target-bound lease.
	// Keep those reads on their existing per-leaf path.
	if _, checking := ctx.Value(publicationReadKey{}).(*publicationReadLease); !r.batch || checking {
		if err := r.closeGate(); err != nil {
			return 0, nil, err
		}
		return readSourceAt(ctx, directory, name, limit)
	}
	if err := publicationReadIdentity(ctx, directory, name, ""); err != nil {
		return 0, nil, err
	}
	if r.releaseGate != nil && (time.Now().After(r.gateUntil) || r.gateContext.Err() != nil) {
		if err := r.closeGate(); err != nil {
			return 0, nil, err
		}
	}
	if r.releaseGate == nil {
		release, err := fixedGate(ctx, directory, false)
		if err != nil {
			return 0, nil, err
		}
		r.releaseGate = release
		if nativeSourceReadSupported() {
			r.nativeDirectory, _ = directory.Open(".")
		}
		r.gateContext = ctx
		r.gateUntil = time.Now().Add(sourceGateRenewal)
		r.gateReads = 0
	}
	r.gateReads++
	defer func() {
		if r.gateReads >= sourceGateReadLimit || !time.Now().Before(r.gateUntil) {
			returned = mergeCompletion(returned, r.closeGate())
			if returned != nil {
				returnedMode, returnedBytes = 0, nil
			}
		}
	}()
	if r.nativeDirectory != nil {
		if mode, raw, supported, err := nativeSourceReadAt(ctx, r.nativeDirectory.Fd(), name, limit, &r.nativeMarkers, r.leafEpoch != 0); supported {
			return mode, raw, err
		}
	}
	if err := checkFixedReadGuard(directory, name); err != nil {
		return 0, nil, err
	}
	return readSourceUnderGate(ctx, directory, name, limit)
}

func readSourceAt(ctx context.Context, directory *os.Root, name string, limit int64) (gateReturned0 fs.FileMode, gateReturned1 []byte, gateReturnedError error) {
	release, err := fixedReadGateContext(ctx, directory, name)
	if err != nil {
		return 0, nil, err
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, release()) }()

	return readSourceUnderGate(ctx, directory, name, limit)
}

func readSourceUnderGate(ctx context.Context, directory *os.Root, name string, limit int64) (fs.FileMode, []byte, error) {
	info, err := directory.Lstat(name)
	if err != nil {
		return 0, nil, err
	}
	var raw []byte
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, readErr := directory.Readlink(name)
		raw, err = []byte(target), readErr
	case info.Mode().IsRegular() && !redirected(info):
		raw, err = readSelectedRegularFile(directory, name, limit, info)
	default:
		return 0, nil, errors.New("unsupported source entry type")
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil, ErrChanged
		}
		return 0, nil, err
	}
	if int64(len(raw)) > limit {
		return 0, nil, errors.New("source input exceeds read limit")
	}
	after, err := directory.Lstat(name)
	if err != nil || !os.SameFile(info, after) || info.Mode() != after.Mode() ||
		info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return 0, nil, ErrChanged
	}
	return info.Mode(), raw, publicationReadContextError(ctx)
}

func components(path string) ([]string, error) {
	return componentsInto(path, nil)
}

func componentsInto(path string, parts []string) ([]string, error) {
	if path == "" || !utf8.ValidString(path) || len(path) > 4096 || strings.ContainsAny(path, "\\:") || strings.HasPrefix(path, "/") {
		return nil, errors.New("invalid relative governance path")
	}
	for _, char := range path {
		if unicode.IsControl(char) {
			return nil, errors.New("control character in governance path")
		}
	}
	if parts == nil {
		parts = strings.Split(path, "/")
	} else {
		for part := range strings.SplitSeq(path, "/") {
			parts = append(parts, part)
		}
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.TrimRight(part, " .") != part {
			return nil, errors.New("noncanonical governance path")
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" ||
			len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9' {
			return nil, errors.New("reserved device path")
		}
	}
	return parts, nil
}

func (s *Store) parent(path string, create bool) (*os.Root, string, error) {
	return s.parentWithSharing(path, create, false)
}

func (s *Store) readParent(path string) (*os.Root, string, error) {
	return s.parentWithSharing(path, false, s.inputSharing)
}

func (s *Store) parentWithSharing(path string, create, sharing bool) (*os.Root, string, error) {
	parts, err := components(path)
	if err != nil {
		return nil, "", err
	}
	directory, err := s.root.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	for index, part := range parts[:len(parts)-1] {
		var created *os.Root
		info, err := directory.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) && create {
			// parent has no context parameter. Preserve its original cancellation
			// range; context-aware writers retain their own surrounding fences.
			created, err = createPrivateDirectoryBeforeRoot(context.Background(), directory, part, func() error { return syncDirectory(directory) })
			if err == nil || errors.Is(err, fs.ErrExist) {
				// A durable leaf cannot depend on unflushed newly created
				// ancestor entries. This branch is mutation-only.
				if created == nil { // A competing creator won; preserve the old barrier.
					if syncErr := syncDirectory(directory); syncErr != nil {
						directory.Close()
						return nil, "", syncErr
					}
				}
				if created != nil {
					err = checkCreatedDirectory(directory, part, created)
					if err == nil {
						info, err = created.Stat(".")
					}
				} else {
					info, err = directory.Lstat(part)
				}
			}
		}
		if err != nil || info == nil || !info.IsDir() || redirected(info) {
			if created != nil {
				created.Close()
			}
			directory.Close()
			if err != nil {
				return nil, "", fmt.Errorf("governance directory: %w", err)
			}
			return nil, "", errors.New("unsafe or missing governance directory")
		}
		if created != nil && s.sceneOwner != nil {
			if err := s.recordSceneDirectory(context.Background(), strings.Join(parts[:index+1], "/"), created); err != nil {
				return nil, "", errors.Join(err, created.Close(), directory.Close())
			}
		}
		next := created
		if next == nil {
			if sharing {
				next, err = openSharedInputDirectory(directory, part)
			} else {
				next, err = openInputDirectory(directory, part)
			}
		}
		directory.Close()
		if err != nil {
			return nil, "", err
		}
		directory = next
	}
	return directory, parts[len(parts)-1], nil
}

func (s *Store) ReadFile(path string, limit int64) ([]byte, error) {
	return s.ReadFileExpected(path, limit, nil)
}

// ReadFileExpected binds an explicitly selected regular file to its original
// inode as well as the pinned parent/opened descriptor checks. Missing or
// replaced entries never become a new implicit selection.
func (s *Store) ReadFileExpected(path string, limit int64, expected fs.FileInfo) (gateReturned0 []byte, gateReturnedError error) {
	if limit <= 0 || limit > 64*1024*1024 {
		return nil, errors.New("invalid governance read limit")
	}
	directory, name, err := s.readParent(path)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	releaseGate, gateErr := fixedReadGate(directory, name)
	if gateErr != nil {
		return nil, gateErr
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, releaseGate()) }()

	info, err := directory.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || redirected(info) {
		return nil, errors.New("governance input is not a regular unredirected file")
	}
	if expected != nil && !os.SameFile(expected, info) {
		return nil, errors.New("selected file identity changed")
	}
	return readSelectedRegularFile(directory, name, limit, info)
}

func readSelectedRegularFile(directory *os.Root, name string, limit int64, info fs.FileInfo) ([]byte, error) {
	file, err := directory.OpenFile(name, os.O_RDONLY|nonblockingFlag(), 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("governance input changed while opening")
	}
	content, err := readBoundedInput(io.LimitReader(file, limit+1), opened.Size(), limit)
	if err == nil && int64(len(content)) > limit {
		err = errors.New("governance input exceeds read limit")
	}
	return content, err
}

func readBoundedInput(reader io.Reader, size, limit int64) ([]byte, error) {
	if size < 1024*1024 || size > limit || size > 64*1024*1024 {
		return io.ReadAll(reader)
	}
	// Allow the EOF read without growing and copying a large executable buffer.
	buffer := bytes.NewBuffer(make([]byte, 0, int(size)+bytes.MinRead))
	_, err := buffer.ReadFrom(reader)
	return buffer.Bytes(), err
}

// ReadDir lists one unredirected directory. Consumers must still validate and
// open each selected entry through Store rather than joining unchecked names.
func (s *Store) ReadDir(path string) (gateReturned0 []fs.DirEntry, gateReturnedError error) {
	directory, name, err := s.readParent(path)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	info, err := directory.Lstat(name)
	if err != nil || !info.IsDir() || redirected(info) {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("unsafe directory listing")
	}
	child, err := directory.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer child.Close()
	releaseGate, gateErr := fixedGate(context.Background(), child, false)
	if gateErr != nil {
		return nil, gateErr
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, releaseGate()) }()

	if gateErr = fixedDirectoryGuard(child); gateErr != nil {
		return nil, gateErr
	}
	actual, err := child.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		return nil, errors.New("directory changed while listing")
	}
	return fs.ReadDir(child.FS(), ".")
}

// ReadRootDir lists the explicitly selected pinned root.
func (s *Store) ReadRootDir() (gateReturned0 []fs.DirEntry, gateReturnedError error) {
	release, err := fixedGate(context.Background(), s.root, false)
	if err != nil {
		return nil, err
	}
	defer func() { gateReturnedError = mergeCompletion(gateReturnedError, release()) }()

	if err = fixedDirectoryGuard(s.root); err != nil {
		return nil, err
	}
	return fs.ReadDir(s.root.FS(), ".")
}

// AtomicWrite requires callers to hold their domain lock when replacing shared
// state. File data is durable before rename; a directory-sync failure after
// rename is reported, since the replacement may already be visible.
func (s *Store) AtomicWrite(path string, content []byte) error {
	return s.atomicWrite(path, content, nil)
}

func (s *Store) atomicWrite(path string, content []byte, beforeRename func() error) error {
	return s.writeFile(path, content, beforeRename, false)
}

// PublishNew atomically publishes a complete new file without replacing any
// existing name, including a file created concurrently by another writer.
func (s *Store) PublishNew(path string, content []byte) error {
	if err := s.writeFile(path, content, nil, true); err != nil {
		return err
	}
	return nil
}

func (s *Store) writeFile(path string, content []byte, beforeRename func() error, exclusive bool) error {
	return s.writeChecked(path, content, beforeRename, exclusive, nil)
}

// ReplaceIfDigest rechecks the exact current bytes and live parent immediately
// before atomic publication. Callers still serialize with their domain lock.
func (s *Store) ReplaceIfDigest(ctx context.Context, path, expected string, content []byte, limit int64) error {
	if !removalDigest.MatchString(expected) || limit <= 0 || limit > 64*1024*1024 {
		return errors.New("invalid content-version replacement")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.writeModeAuthorizedContext(ctx, path, content, nil, false, func(directory *os.Root, name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		file, info, err := openRegularAt(directory, name)
		if err != nil {
			return ErrChanged
		}
		defer file.Close()
		size, digest, err := hashRetainedInput(file, limit)
		if err != nil || size > limit || digest != expected {
			return ErrChanged
		}
		live, liveName, err := s.parent(path, false)
		if err != nil {
			return ErrChanged
		}
		defer live.Close()
		before, beforeErr := directory.Stat(".")
		after, afterErr := live.Stat(".")
		entry, entryErr := live.Lstat(liveName)
		if beforeErr != nil || afterErr != nil || entryErr != nil || redirected(entry) || !os.SameFile(before, after) || !os.SameFile(info, entry) {
			return ErrChanged
		}
		return nil
	}, 0600, nil, false)
}

func (s *Store) writeChecked(path string, content []byte, beforeRename func() error, exclusive bool, check func(*os.Root, string) error) error {
	return s.writeModeAuthorized(path, content, beforeRename, exclusive, check, 0600, nil, false)
}

func (s *Store) writeModeChecked(path string, content []byte, beforeRename func() error, exclusive bool, check func(*os.Root, string) error, mode fs.FileMode) error {
	return s.writeModeAuthorized(path, content, beforeRename, exclusive, check, mode, nil, true)
}

func (s *Store) writeModeAuthorized(path string, content []byte, beforeRename func() error, exclusive bool, check func(*os.Root, string) error, mode fs.FileMode, authorize func(PublicationProof) error, requireLiveParent bool) error {
	return s.writeModeAuthorizedContext(context.Background(), path, content, beforeRename, exclusive, check, mode, authorize, requireLiveParent)
}
func (s *Store) writeModeAuthorizedContext(ctx context.Context, path string, content []byte, beforeRename func() error, exclusive bool, check func(*os.Root, string) error, mode fs.FileMode, authorize func(PublicationProof) error, requireLiveParent bool) error {
	return s.writeModeAuthorizedInputContext(ctx, path, content, beforeRename, exclusive, check, mode, authorize, requireLiveParent, nil, false, nil)
}
func (s *Store) writeModeAuthorizedInputContext(ctx context.Context, path string, content []byte, beforeRename func() error, exclusive bool, check func(*os.Root, string) error, mode fs.FileMode, authorize func(PublicationProof) error, requireLiveParent bool, capturedCheck func(*os.Root, string) error, expectedPresent bool, selectOriginal func(*os.Root, string) (*fixedInput, error)) error {
	return s.writeModeFencedInputContext(ctx, path, content, beforeRename, exclusive, check, mode, authorize, requireLiveParent, capturedCheck, expectedPresent, selectOriginal, nil)
}

func (s *Store) writeModeFencedInputContext(ctx context.Context, path string, content []byte, beforeRename func() error, exclusive bool, check func(*os.Root, string) error, mode fs.FileMode, authorize func(PublicationProof) error, requireLiveParent bool, capturedCheck func(*os.Root, string) error, expectedPresent bool, selectOriginal func(*os.Root, string) (*fixedInput, error), pureCheck func(context.Context) error) (returned error) {
	if expectedPresent && (capturedCheck == nil || check == nil || selectOriginal == nil || exclusive) {
		return ErrChanged
	}
	if mode & ^fs.FileMode(0777) != 0 {
		return errors.New("invalid owned file publication mode")
	}
	operation := privatePublicationOperation
	if expectedPresent && mode != 0600 {
		operation = authoredReplacementOperation
	}
	if err := operationSupported(ctx, operation, mode); err != nil {
		return err
	}
	directory, name, err := s.parent(path, !expectedPresent)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := s.checkPublicationParent(ctx, path, directory); err != nil {
		return err
	}
	// Capture the original directory chain before any pre-publication hook can
	// move its names. Pinned writers keep using these originals; live-name
	// writers additionally require the same path at each publication boundary.
	pathSelection, closePathSelection, err := s.selectDirectoryPathForOperation(ctx, path, directory)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closePathSelection(); closeErr != nil {
			if returned == nil {
				returned = fixedFailure(FixedOutcome{Status: "committed-directory-close-unconfirmed", Target: path, Published: true, Committed: true, Durable: true}, closeErr)
			} else {
				returned = errors.Join(returned, closeErr)
			}
		}
	}()
	ctx = context.WithValue(ctx, directoryPathContextKey{}, pathSelection)
	var selected *fixedInput
	var selectErr error
	if expectedPresent {
		selected, selectErr = selectOriginal(directory, name)
	} else {
		selected, selectErr = fixedSelect(directory, name)
	}
	if selectErr != nil {
		return selectErr
	}
	if expectedPresent && (selected == nil || capturedCheck == nil || exclusive) {
		// A typed InputVersion is present-only. An absent independent writer
		// snapshot must never select the new-file fast publication branch.
		return ErrChanged
	}
	defer selected.close()
	if err := platformPreparedPublication(selected, expectedPresent, mode); err != nil {
		return err
	}
	if info, err := directory.Lstat(name); err == nil {
		if exclusive {
			return fs.ErrExist
		}
		if !info.Mode().IsRegular() || redirected(info) {
			return errors.New("unsafe governance replacement target")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := ".tenetora-write-" + hex.EncodeToString(nonce[:])
	anchorName := ""
	if authorize != nil {
		anchorName = ".tenetora-init-pub-" + hex.EncodeToString(nonce[:])
	}
	if err := checkReplacementArtifacts(ctx, path, name, temporary, anchorName); err != nil {
		return err
	}
	file, err := createPrivateFile(ctx, directory, temporary, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	createdID, err := publicationHandleID(file)
	if err != nil {
		file.Close()
		return err
	}
	var candidateProfile nativeInputProfile
	var releaseProfile func() error
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			if returned == nil {
				returned = &FixedError{FixedOutcome{Status: "committed-file-close-unconfirmed", Target: path, Published: true, Committed: true, Durable: true}, closeErr}
			} else {
				returned = errors.Join(returned, closeErr)
			}
		}
	}()
	defer func() {
		var closeErr error
		if candidateProfile != nil {
			closeErr = candidateProfile.Close()
		}
		if releaseProfile != nil {
			closeErr = errors.Join(closeErr, releaseProfile())
		}
		if closeErr != nil {
			if returned == nil {
				returned = &FixedError{FixedOutcome{Status: "committed-profile-close-unconfirmed", Target: path, Published: true, Committed: true, Durable: true}, closeErr}
			} else {
				returned = errors.Join(returned, closeErr)
			}
		}
	}()
	retainIssued := false
	profileSeal := func() string {
		if candidateProfile != nil {
			return candidateProfile.Seal()
		}
		return ""
	}
	defer func() {
		if retainIssued {
			return
		}
		if err := checkNamedHeldFile(directory, temporary, file, createdID); err == nil {
			if err := removeProfiledPublication(directory, temporary, file, createdID, profileSeal()); err != nil {
				if returned == nil {
					returned = &FixedError{FixedOutcome{Status: "committed-cleanup-unconfirmed", Target: path, Published: true, Committed: true, Durable: true}, err}
				} else {
					returned = errors.Join(returned, err)
				}
			}
		}
	}()
	_, writeErr := file.Write(content)
	if writeErr == nil {
		candidateProfile, releaseProfile, writeErr = platformPrepareCandidate(file, selected, mode)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if writeErr != nil {
		return writeErr
	}
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return err
		}
	}
	current, err := directory.Lstat(temporary)
	if err != nil || !current.Mode().IsRegular() || checkNamedHeldFile(directory, temporary, file, createdID) != nil {
		return errors.New("temporary write input changed before publication")
	}
	if check != nil {
		if err := check(directory, name); err != nil {
			return err
		}
	}
	if pureCheck != nil {
		if err := runPublicationCheck(ctx, nil, pureCheck); err != nil {
			return err
		}
		if check != nil {
			if err := check(directory, name); err != nil {
				return err
			}
		}
	}
	if requireLiveParent {
		live, liveName, err := s.parent(path, false)
		if err != nil {
			return ErrChanged
		}
		afterErr := sameDirectoryRoots(directory, live)
		live.Close()
		if afterErr != nil || liveName != name {
			return ErrChanged
		}
	}
	proposalID, e := publicationHandleID(file)
	if e != nil {
		return e
	}
	if candidateProfile != nil {
		if err := candidateProfile.Check(); err != nil {
			return err
		}
	}
	proposal := fixedVersion{ID: proposalID, SHA: contentDigest(content), Mode: uint32(mode), NativeProfile: profileSeal()}
	intent := fixedIntent(ctx)
	if intent != "" || anchorName != "" {
		proposal.Generation, err = retainedFileGeneration(file)
		if err != nil {
			return err
		}
	}
	anchorIssued := false
	authorizeAnchor := func(commit func(PublicationProof) error, durablePreparation bool) (anchorErr error) {
		anchor := anchorName
		if err := platformProfiledNamespaceHeld(directory, directory, temporary, anchor, file, createdID, profileSeal(), true); err != nil {
			return err
		}
		defer func() {
			if !anchorIssued && !retainIssued {
				if checkNamedHeldFile(directory, anchor, file, createdID) == nil {
					if err := removeProfiledPublication(directory, anchor, file, createdID, profileSeal()); err != nil {
						anchorErr = errors.Join(anchorErr, err)
					}
				}
			}
		}()
		if !durablePreparation {
			if err := syncDirectory(directory); err != nil {
				return err
			}
		}
		parentID, err := removalDirectoryID(directory)
		if err != nil {
			return err
		}
		parent, _ := splitRelative(path)
		proof := PublicationProof{Format: "tenetora-go-publication-v1", Root: s.Fingerprint(), Path: path, Temporary: relativeJoin(parent, temporary), Anchor: relativeJoin(parent, anchor), ParentID: parentID, FileID: proposal.ID, SHA: proposal.SHA, Mode: proposal.Mode, NativeProfile: proposal.NativeProfile, Generation: proposal.Generation}
		if err := commit(proof); err != nil {
			// The callback still rejects publication. Preserve only our exact held
			// proposal when its reference escaped to an owner journal before error.
			retainIssued = retainsIssuedPublication(err, proof)
			return err
		}
		anchorIssued = true
		// Authorizing the durable receipt may wait on another domain. Recheck
		// the mutable target version and live parent after that work.
		if check != nil {
			if err := check(directory, name); err != nil {
				return err
			}
		}
		live, _, err := s.parent(path, false)
		if err != nil {
			return ErrChanged
		}
		actualErr := sameDirectoryRoots(directory, live)
		live.Close()
		if actualErr != nil {
			return ErrChanged
		}
		if checkNamedHeldFile(directory, temporary, file, createdID) != nil || checkNamedHeldFile(directory, anchor, file, createdID) != nil {
			return ErrChanged
		}
		if candidateProfile != nil {
			return candidateProfile.Check()
		}
		return nil
	}
	if anchorName != "" && intent == "" && expectedPresent && pureCheck == nil {
		handled, err := s.exchangeAnchoredCandidate(ctx, path, directory, name, temporary, selected, proposal, check, capturedCheck, authorize, authorizeAnchor)
		if handled && err != fixedExchangeUnsupported {
			outcome, fixed := FixedOutcomeFromError(err)
			retainIssued = retainIssued || fixed && outcome.RecoveryRequired
			return err
		}
	}
	if anchorName != "" && !anchorIssued {
		if err := authorizeAnchor(authorize, false); err != nil {
			return err
		}
	}
	if err := s.publishFixedInputFenced(ctx, directory, path, name, temporary, selected, proposal, check, exclusive, requireLiveParent || check != nil, capturedCheck, expectedPresent, pureCheck, anchorName != ""); err != nil {
		return err
	}
	return s.recordSceneInput(ctx, path, file, createdID, contentDigest(content))
}

// Lock uses an OS-owned lock, not a claimed PID/token. Locks are never removed:
// unlinking a lock inode can let another process lock a different file.
func (s *Store) Lock(ctx context.Context, path string) (func() error, error) {
	return s.lock(ctx, path, nil)
}

// LockExisting shares the native lock and live-inode validation without ever
// creating a missing lock or parent. A separate existence precheck is not a
// substitute for this mode: the entry can disappear before acquisition.
func (s *Store) LockExisting(ctx context.Context, path string) (func() error, error) {
	return s.lockMode(ctx, path, nil, false)
}

func (s *Store) lock(ctx context.Context, path string, beforeAcquire func() error) (func() error, error) {
	return s.lockMode(ctx, path, beforeAcquire, true)
}

func (s *Store) lockMode(ctx context.Context, path string, beforeAcquire func() error, create bool) (func() error, error) {
	return s.lockModeFile(ctx, path, beforeAcquire, create, nil)
}

// acquired receives the actual lock-owning handle, without reopening its name.
// The release function remains its sole owner; borrowers cannot outlive it.
func (s *Store) lockModeFile(ctx context.Context, path string, beforeAcquire func() error, create bool, acquired func(*os.File) error) (func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := operationSupported(ctx, privateLockOperation, 0600); err != nil {
		return nil, err
	}
	directory, name, err := s.parent(path, create)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	if release, handled, err := platformStoreLock(ctx, s, directory, name, create, beforeAcquire, acquired); handled {
		return release, err
	}
	file, err := openLockFileMode(directory, name, privateCreationOpener(ctx, directory), create)
	if err != nil {
		_, parentErr := directory.Stat(".")
		entry, entryErr := directory.Lstat(name)
		regular := entryErr == nil && entry.Mode().IsRegular() && !redirected(entry)
		return nil, fmt.Errorf("lock open failed (parent-present=%t, entry-present=%t, regular-entry=%t): %w", parentErr == nil, entryErr == nil, regular, err)
	}
	info, statErr := file.Stat()
	current, currentErr := directory.Lstat(name)
	if statErr != nil || currentErr != nil || !info.Mode().IsRegular() || redirected(current) || !os.SameFile(info, current) {
		file.Close()
		return nil, errors.New("lock changed while opening")
	}
	if beforeAcquire != nil {
		if err := beforeAcquire(); err != nil {
			file.Close()
			return nil, err
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			file.Close()
			return nil, err
		}
		locked, err := tryLock(file)
		if err != nil {
			file.Close()
			return nil, err
		}
		if locked {
			if err := ctx.Err(); err != nil {
				file.Close()
				return nil, err
			}
			if err := s.validateAcquiredLock(directory, path, info); err != nil {
				file.Close()
				return nil, err
			}
			if acquired != nil {
				if err := acquired(file); err != nil {
					return nil, errors.Join(err, file.Close())
				}
			}
			return file.Close, nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			file.Close()
			return nil, fmt.Errorf("governance lock: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

// Establish a lock entry once. Existing entries are opened without O_CREATE,
// so disappearance cannot silently create another inode. A simultaneous
// creator may win publication; inspect and open that regular entry exactly once.
func openLockFile(directory *os.Root, name string, open func(string, int, fs.FileMode) (*os.File, error)) (*os.File, error) {
	return openLockFileMode(directory, name, open, true)
}

func openLockFileMode(directory *os.Root, name string, open func(string, int, fs.FileMode) (*os.File, error), create bool) (*os.File, error) {
	initial, err := directory.Lstat(name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil && (!initial.Mode().IsRegular() || redirected(initial)) {
		return nil, errors.New("unsafe lock file")
	}
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil, err
		}
		file, createErr := open(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|nonblockingFlag(), 0o600)
		if createErr == nil {
			return file, nil
		}
		if !errors.Is(createErr, fs.ErrExist) && !errors.Is(createErr, fs.ErrNotExist) {
			return nil, createErr
		}
	}
	current, err := directory.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !current.Mode().IsRegular() || redirected(current) || (initial != nil && !os.SameFile(initial, current)) {
		return nil, errors.New("lock entry changed before open")
	}
	file, err := open(name, os.O_RDWR|nonblockingFlag(), 0)
	if err != nil {
		return nil, err
	}
	info, statErr := file.Stat()
	latest, latestErr := directory.Lstat(name)
	if statErr != nil || latestErr != nil || !info.Mode().IsRegular() || redirected(latest) || !os.SameFile(current, info) || !os.SameFile(info, latest) {
		file.Close()
		return nil, errors.New("lock entry changed during open")
	}
	return file, nil
}

// A lock may wait on an inode that has since been moved out of the selected
// state path. Holding that obsolete inode must not authorize a write through a
// freshly resolved Store path. Recheck the live parent as well as the file.
func (s *Store) validateAcquiredLock(original *os.Root, path string, locked fs.FileInfo) error {
	live, name, err := s.parent(path, false)
	if err != nil {
		return err
	}
	defer live.Close()
	before, beforeErr := original.Stat(".")
	after, afterErr := live.Stat(".")
	entry, entryErr := live.Lstat(name)
	if beforeErr != nil || afterErr != nil || entryErr != nil ||
		!os.SameFile(before, after) || !entry.Mode().IsRegular() || redirected(entry) || !os.SameFile(locked, entry) {
		return errors.New("lock target or parent changed during acquisition")
	}
	return nil
}

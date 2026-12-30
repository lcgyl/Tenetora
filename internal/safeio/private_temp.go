package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
)

// PrivateTemp is one newly created SDK work namespace. The sealed creation
// handle, original parent and native private-root metadata remain its witness;
// an existing path, hash or displayed Go permission cannot construct one.
// Callers must stop and confirm their SDK process tree before Cleanup.
type PrivateTemp struct {
	mu                     sync.Mutex
	path, name             string
	parent, store          *Store
	sandboxStore           *Store
	sandboxRoot            *os.Root
	sandboxName            string
	sandboxFile            *os.File
	sandboxID              string
	sandboxSecurity        string
	sdkWorkspace           string
	created                *os.Root
	parentVersion, version *MetadataVersion
	id                     string
	inventory              sceneInventory
	directoryProtection    []sceneDirectoryProtection
	sceneReadGuards        []func() error
	rootObject             *sceneEntry
	producer               *SceneProducer
	closed                 bool
	closeErr               error
}

func (*PrivateTemp) String() string   { return "private temporary namespace (sealed)" }
func (*PrivateTemp) GoString() string { return "private temporary namespace (sealed)" }

// NewPrivateTemp reuses the exclusive platform private-directory creator.
// It never accepts an existing name or repairs permissions. SDK principal
// files still use the ordinary private publication/input contracts.
func NewPrivateTemp(ctx context.Context, prefix string) (result *PrivateTemp, returned error) {
	return newPrivateTemp(ctx, prefix, createPrivateDirectory)
}

// The production creator is fixed above. The private parameter permits native
// tests to observe a real post-creation failure without a process/global hook.
func newPrivateTemp(ctx context.Context, prefix string, create func(context.Context, *os.Root, string) (*os.Root, error)) (result *PrivateTemp, returned error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(prefix) < 1 || len(prefix) > 80 || strings.Trim(prefix, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return nil, errors.New("invalid private temporary prefix")
	}
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return nil, err
	}
	parent, err := Open(os.TempDir())
	if err != nil {
		return nil, err
	}
	temp := &PrivateTemp{parent: parent}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, temp.closeLocked())
			if temp.path != "" {
				returned = &privateTempRetentionError{scene: temp.path, cause: returned}
			}
		}
	}()
	temp.parentVersion, err = parent.SelectMetadata(ctx, ".", MetadataObserve)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 8; attempt++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, err
		}
		name := prefix + hex.EncodeToString(nonce[:])
		if err := temp.parentVersion.CheckDirectory(ctx, parent, "."); err != nil {
			return nil, err
		}
		created, err := create(ctx, parent.root, name)
		if errors.Is(err, os.ErrExist) && !privateTempCreationRetained(err) {
			continue
		}
		if err != nil {
			if privateTempCreationRetained(err) {
				temp.path, temp.name = filepath.Join(parent.Path(), name), name
			}
			return nil, err
		} // Unknown late creation state remains preserved.
		temp.path, temp.name = filepath.Join(parent.Path(), name), name
		temp.created = created
		break
	}
	if temp.created == nil {
		return nil, errors.New("private temporary exclusive creation exhausted")
	}
	temp.id, err = DirectoryIdentity(temp.created)
	if err != nil {
		return nil, err
	}
	rootFile, err := openMetadataObject(parent.root, temp.name, true, MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	temp.rootObject = &sceneEntry{file: rootFile}
	rootID, err := publicationHandleID(rootFile)
	if err != nil || rootID != temp.id {
		return nil, errors.Join(ErrChanged, err)
	}
	temp.rootObject.info, err = rootFile.Stat()
	if err != nil {
		return nil, err
	}
	temp.rootObject.metadata, err = observeMetadata(rootFile, temp.rootObject.info, rootID, MetadataObserve)
	if err != nil {
		return nil, err
	}
	temp.rootObject.security, err = sceneSecurity(rootFile)
	if err != nil {
		return nil, err
	}
	temp.version, err = parent.SelectMetadata(ctx, temp.name, MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	facts, err := temp.version.Facts()
	if err != nil || facts.Kind != "directory" || !facts.OwnerVerified || facts.NativeID != temp.id {
		return nil, errors.Join(ErrChanged, err)
	}
	if err := temp.checkLocked(ctx); err != nil {
		return nil, err
	}
	temp.store, err = Open(temp.path)
	if err != nil {
		return nil, err
	}
	temp.store.sceneOwner = temp
	selected, err := temp.store.SelectMetadata(ctx, ".", MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	selectedFacts, factsErr := selected.Facts()
	checkErr := selected.CheckDirectory(ctx, temp.store, ".")
	closeErr := selected.Close()
	if factsErr != nil || checkErr != nil || closeErr != nil || selectedFacts.NativeID != temp.id {
		return nil, errors.Join(ErrChanged, factsErr, checkErr, closeErr)
	}
	if err := temp.checkLocked(ctx); err != nil {
		return nil, err
	}
	if err := syncDirectory(parent.root); err != nil {
		return nil, err
	}
	return temp, nil
}
func (t *PrivateTemp) Path() string {
	if t == nil {
		return ""
	}
	return t.path
}

// Store is the already selected child store. A caller closing it invalidates
// later use; Path alone never reselects or grants cleanup ownership.
func (t *PrivateTemp) Store() *Store {
	if t == nil {
		return nil
	}
	if t.sandboxStore != nil {
		return t.sandboxStore
	}
	return t.store
}

// OpenSandbox creates a child namespace whose contents are disposable SDK
// state. The outer PrivateTemp remains the owner of the child directory and
// is still cleaned through its original creator ledger.
func (t *PrivateTemp) OpenSandbox(ctx context.Context, name string) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sandboxStore != nil || t.store == nil || name == t.sdkWorkspace {
		return ErrChanged
	}
	if err := t.checkLocked(ctx); err != nil {
		return err
	}
	if err := t.store.EnsureDirectory(ctx, name); err != nil {
		return err
	}
	t.inventory.mu.Lock()
	entry := t.inventory.entries[name]
	if entry == nil || !entry.directory() || entry.file == nil {
		t.inventory.mu.Unlock()
		return ErrChanged
	}
	sandboxFile, sandboxID, sandboxSecurity := entry.file, entry.id(), entry.security
	t.inventory.mu.Unlock()
	path := filepath.Join(t.path, filepath.FromSlash(name))
	// Reopen through the creation-bound root. Opening the absolute path would
	// canonicalize a replacement or redirected directory and bind SDK I/O to
	// a foreign namespace.
	sandboxRoot, err := t.created.OpenRoot(name)
	if err != nil {
		return err
	}
	actual, err := DirectoryIdentity(sandboxRoot)
	if err != nil {
		sandboxRoot.Close()
		return err
	}
	if actual != sandboxID {
		sandboxRoot.Close()
		return ErrChanged
	}
	storeRoot, err := t.created.OpenRoot(name)
	if err != nil {
		sandboxRoot.Close()
		return err
	}
	store := &Store{root: storeRoot, path: path, sceneOwner: t, scenePrefix: name}
	t.sandboxStore, t.sandboxRoot, t.sandboxName = store, sandboxRoot, name
	t.sandboxFile, t.sandboxID, t.sandboxSecurity = sandboxFile, sandboxID, sandboxSecurity
	if err := t.checkSandboxLocked(ctx); err != nil {
		t.sandboxStore = nil
		t.sandboxRoot = nil
		t.sandboxName = ""
		t.sandboxFile, t.sandboxID, t.sandboxSecurity = nil, "", ""
		return errors.Join(err, store.Close(), sandboxRoot.Close())
	}
	return nil
}

// OpenSandboxRoot returns another creation-bound handle for the SDK query
// owner. The caller owns the returned handle and must close it before cleanup.
func (t *PrivateTemp) OpenSandboxRoot(ctx context.Context) (*os.Root, error) {
	if t == nil {
		return nil, ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.checkLocked(ctx); err != nil {
		return nil, err
	}
	if t.sandboxRoot == nil {
		return nil, ErrChanged
	}
	return t.sandboxRoot.OpenRoot(".")
}

func (t *PrivateTemp) SandboxPath() string {
	if t == nil || t.sandboxStore == nil {
		return ""
	}
	return filepath.Join(t.path, filepath.FromSlash(t.sandboxName))
}

// SandboxRelative maps a sandbox-local name to the outer scene ledger path.
// It is used when a declared SDK output is re-authenticated after the SDK
// process has finished.
func (t *PrivateTemp) SandboxRelative(relative string) string {
	if t == nil || t.sandboxName == "" {
		return ""
	}
	return t.sandboxName + "/" + filepath.ToSlash(relative)
}

// PrepareSandboxOutput declares one SDK output before the external process
// starts. The object is created through the scene-owned store, so cleanup can
// later authenticate its identity and bytes instead of adopting a path that
// merely appeared after process exit.
func (t *PrivateTemp) PrepareSandboxOutput(ctx context.Context, relative string, raw []byte, mode fs.FileMode) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.checkLocked(ctx); err != nil {
		return err
	}
	if t.sandboxStore == nil {
		return ErrChanged
	}
	if err := t.sandboxStore.PublishModeContext(ctx, relative, raw, mode); err != nil {
		return err
	}
	return t.checkLocked(ctx)
}

// CleanupSandbox removes only the contents of the explicitly created SDK
// sandbox, after the caller proves the SDK process tree is closed. Unknown
// entries retain the complete sandbox; the outer scene, parent and source
// objects remain governed by the normal PrivateTemp creator ledger.
func (t *PrivateTemp) CleanupSandbox(ctx context.Context) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sandboxStore == nil || t.sandboxRoot == nil {
		return ErrChanged
	}
	// The same complete creator ledger covers both the child and the outer
	// scene. Closing extra readers grants no new object or deletion authority.
	// cleanupLocked performs the complete preflight before releasing guards or
	// restoring permissions. Failed cleanup is terminal for this owner, including
	// an unknown-member preflight failure; its original disk scene is retained.
	return t.closeSandboxThenCleanup(ctx)
}

func (t *PrivateTemp) closeSandboxThenCleanup(ctx context.Context) error {
	if t.sandboxRoot != nil {
		if err := t.sandboxRoot.Close(); err != nil {
			return err
		}
		t.sandboxRoot = nil
	}
	if t.sandboxStore != nil {
		if err := t.sandboxStore.Close(); err != nil {
			return err
		}
		t.sandboxStore = nil
	}
	t.sandboxName = ""
	t.sandboxFile, t.sandboxID, t.sandboxSecurity = nil, "", ""
	return t.cleanupLocked(ctx)
}

func (t *PrivateTemp) checkSandboxLocked(ctx context.Context) error {
	if t.sandboxStore == nil || t.sandboxRoot == nil || t.sandboxFile == nil || t.sandboxName == "" {
		return ErrChanged
	}
	if err := checkCreatedDirectory(t.created, t.sandboxName, t.sandboxRoot); err != nil {
		return err
	}
	actual, err := DirectoryIdentity(t.sandboxRoot)
	if err != nil || actual != t.sandboxID {
		return errors.Join(ErrChanged, err)
	}
	fileID, err := publicationHandleID(t.sandboxFile)
	if err != nil || fileID != t.sandboxID {
		return errors.Join(ErrChanged, err)
	}
	security, err := sceneSecurity(t.sandboxFile)
	if err != nil || security != t.sandboxSecurity {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

// checkSandboxInventoryLocked compares the complete sandbox tree with the
// creator ledger before any removal. Unknown files, directories, links and
// missing/replaced entries therefore retain the whole recovery scene.
func (t *PrivateTemp) checkSandboxInventoryLocked(ctx context.Context) error {
	prefix := t.sandboxName + "/"
	wanted := map[string]struct{}{}
	for name := range t.inventory.entries {
		if strings.HasPrefix(name, prefix) {
			wanted[strings.TrimPrefix(name, prefix)] = struct{}{}
		}
	}
	seen := map[string]struct{}{}
	count := 0
	var walk func(string) error
	walk = func(directory string) error {
		var entries []fs.DirEntry
		var err error
		if directory == "" {
			entries, err = t.sandboxStore.ReadRootDirBounded(ctx, 4097)
		} else {
			entries, err = t.sandboxStore.ReadDirBounded(ctx, directory, 4097)
		}
		if err != nil {
			return err
		}
		count += len(entries)
		if count > 4096 {
			return errors.New("private SDK sandbox exceeds cleanup bound")
		}
		for _, entry := range entries {
			name := entry.Name()
			relative := name
			if directory != "" {
				relative = directory + "/" + name
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("private SDK sandbox contains a redirected entry %q: %w", relative, ErrChanged)
			}
			if _, ok := wanted[relative]; !ok {
				return fmt.Errorf("private SDK sandbox has an unknown member %q; entire scene retained: %w", relative, ErrChanged)
			}
			seen[relative] = struct{}{}
			if entry.IsDir() {
				if err := walk(relative); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(""); err != nil {
		return err
	}
	if len(seen) != len(wanted) {
		return fmt.Errorf("private SDK sandbox is missing a creator entry; entire scene retained: %w", ErrChanged)
	}
	return nil
}

func (t *PrivateTemp) checkLocked(ctx context.Context) error {
	if t == nil || t.closed || t.parent == nil || t.created == nil || t.version == nil {
		return ErrChanged
	}
	if t.store != nil {
		t.store.inputLifetime.RLock()
		closed := t.store.inputClosed
		t.store.inputLifetime.RUnlock()
		if closed {
			return ErrChanged
		}
	}
	if err := t.parentVersion.CheckDirectory(ctx, t.parent, "."); err != nil {
		return err
	}
	if err := t.version.CheckDirectory(ctx, t.parent, t.name); err != nil {
		return err
	}
	if t.rootObject == nil {
		return ErrChanged
	}
	if err := t.rootObject.check(ctx, t.parent.root, t.name); err != nil {
		return err
	}
	actual, err := DirectoryIdentity(t.created)
	if err != nil || actual != t.id {
		return errors.Join(ErrChanged, err)
	}
	if err := checkCreatedDirectory(t.parent.root, t.name, t.created); err != nil {
		return err
	}
	if t.sandboxStore != nil {
		if err := t.checkSandboxLocked(ctx); err != nil {
			return err
		}
	}
	return nil
}

// checkRootIdentityLocked validates the creation-bound parent and root
// identities while allowing the root's child inventory to change during a
// controlled SDK operation. Child integrity is checked by the scene ledger.
func (t *PrivateTemp) checkRootIdentityLocked(ctx context.Context) error {
	if t == nil || t.closed || t.parent == nil || t.created == nil || t.version == nil {
		return ErrChanged
	}
	if err := t.parentVersion.CheckDirectory(ctx, t.parent, "."); err != nil {
		return err
	}
	actual, err := DirectoryIdentity(t.created)
	if err != nil || actual != t.id {
		return errors.Join(ErrChanged, err)
	}
	return checkCreatedDirectory(t.parent.root, t.name, t.created)
}
func (t *PrivateTemp) Check(ctx context.Context) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.checkLocked(ctx)
}
func (t *PrivateTemp) closeLocked() (returned error) {
	if t == nil {
		return nil
	}
	if t.closed {
		return t.closeErr
	}
	t.closed = true
	returned = errors.Join(returned, t.closeInventory())
	for _, close := range t.sceneReadGuards {
		returned = errors.Join(returned, close())
	}
	t.sceneReadGuards = nil
	for _, protection := range t.directoryProtection {
		returned = errors.Join(returned, protection.close())
	}
	t.directoryProtection = nil
	if t.rootObject != nil {
		returned = errors.Join(returned, t.rootObject.close())
	}
	if t.sandboxRoot != nil {
		returned = errors.Join(returned, t.sandboxRoot.Close())
	}
	if t.sandboxStore != nil {
		returned = errors.Join(returned, t.sandboxStore.Close())
	}
	if t.version != nil {
		returned = errors.Join(returned, t.version.Close())
	}
	if t.store != nil {
		returned = errors.Join(returned, t.store.Close())
	}
	if t.created != nil {
		returned = errors.Join(returned, t.created.Close())
	}
	if t.parentVersion != nil {
		returned = errors.Join(returned, t.parentVersion.Close())
	}
	if t.parent != nil {
		returned = errors.Join(returned, t.parent.Close())
	}
	t.closeErr = returned
	return returned
}
func (t *PrivateTemp) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closeLocked()
}

// Cleanup consumes only this freshly created work namespace after the caller
// confirms writer closure. Every traversal stays on the original pinned Root.
// A renamed/replaced public namespace is preserved, never recursively adopted.
func (t *PrivateTemp) Cleanup(ctx context.Context) error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cleanupLocked(ctx)
}

func (t *PrivateTemp) cleanupLocked(ctx context.Context) (returned error) {
	if t == nil {
		return nil
	}
	if t.closed {
		if t.closeErr != nil {
			return t.closeErr
		}
		return ErrChanged
	}
	// Failed cleanup is terminal for this original resource owner. Resource
	// release still runs once, but later Close cannot erase the cleanup error.
	rootDispositionAccepted, namespaceSyncConfirmed := false, false
	defer func() {
		remaining := len(t.inventory.entries)
		releaseErr := t.closeLocked()
		returned = errors.Join(returned, releaseErr)
		t.closeErr = returned
		acceptancetrace.Payload("sdk-scene-cleanup-result", map[string]any{"root": t.path, "original_root_id": t.id,
			"original_root_disposition_accepted": rootDispositionAccepted, "namespace_sync_confirmed": namespaceSyncConfirmed,
			"owner_release_confirmed": releaseErr == nil, "owner_release_error": fmt.Sprint(releaseErr), "remaining_creator_entries": remaining,
			"cleanup_succeeded": returned == nil, "error": fmt.Sprint(returned)})
	}()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if t.producer != nil {
		return errors.New("private scene producer is still active; original scene retained")
	}
	if err := t.checkInventoryLocked(ctx); err != nil {
		return err
	}
	for _, close := range t.sceneReadGuards {
		if err := close(); err != nil {
			return err
		}
	}
	t.sceneReadGuards = nil
	if len(t.directoryProtection) != 0 {
		if err := t.restoreSceneDirectories(ctx); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(t.inventory.entries))
	for name := range t.inventory.entries {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		di, dj := strings.Count(names[i], "/"), strings.Count(names[j], "/")
		if di != dj {
			return di > dj
		}
		return names[i] > names[j]
	})
	for _, relative := range names {
		if err := t.store.fixedProbe("scene-before-remove", t.created, relative); err != nil {
			return err
		}
		parent, name, err := t.openSceneCleanupParent(ctx, relative)
		if err != nil {
			return err
		}
		entry := t.inventory.entries[relative]
		if entry.directory() {
			entries, err := t.store.ReadDirBounded(ctx, relative, 4096)
			if err != nil {
				return errors.Join(err, parent.Close())
			}
			if len(entries) != 0 {
				return errors.Join(fmt.Errorf("private scene directory %q gained a member; remaining scene retained: %w", relative, ErrChanged), parent.Close())
			}
		}
		var removeErr error
		// The platform remover begins with this same original entry's complete
		// check, then keeps its native ID/permission/byte/name deletion fences.
		// Repeating the full check here only consumes the bounded cleanup budget.
		removeErr = removeSceneEntry(ctx, parent, name, entry)
		if err := errors.Join(removeErr, parent.Close()); err != nil {
			return err
		}
		if err := entry.close(); err != nil {
			return err
		}
		delete(t.inventory.entries, relative)
	}
	if err := t.checkInventoryLocked(ctx); err != nil {
		return err
	}
	// The private scene's own store/metadata handles must not keep the
	// directory alive while the creation-bound root is being removed.
	if t.store != nil {
		if err := t.store.Close(); err != nil {
			return err
		}
		t.store = nil
	}
	if t.version != nil {
		if err := t.version.Close(); err != nil {
			return err
		}
		t.version = nil
	}
	if err := t.rootObject.check(ctx, t.parent.root, t.name); err != nil {
		return err
	}
	if err := t.created.Close(); err != nil {
		return err
	}
	t.created = nil
	if err := t.parentVersion.CheckDirectory(ctx, t.parent, "."); err != nil {
		return err
	}
	if err := removeSceneEntry(ctx, t.parent.root, t.name, t.rootObject); err != nil {
		return err
	}
	rootDispositionAccepted = true
	if err := syncDirectory(t.parent.root); err != nil {
		return err
	}
	namespaceSyncConfirmed = true
	return nil
}

// Cleanup's full preflight checks all members before any deletion. Subsequent
// removals validate their original ancestor chain and exact leaf; directory
// removal is nonrecursive and requires an empty listing. This keeps late
// foreign objects intact without rehashing every other file for every leaf.
// Each leaf gets a fresh root-to-parent walk. Every ancestor is checked against
// its creator entry before opening the next level; no checked path is cached
// across removals, and the caller owns only the returned temporary parent.
func (t *PrivateTemp) openSceneCleanupParent(ctx context.Context, relative string) (*os.Root, string, error) {
	if err := t.checkLocked(ctx); err != nil {
		return nil, "", err
	}
	parts, err := components(relative)
	if err != nil {
		return nil, "", err
	}
	parent, err := t.created.OpenRoot(".")
	if err != nil {
		return nil, "", err
	}
	fail := func(err error) (*os.Root, string, error) {
		return nil, "", errors.Join(err, parent.Close())
	}
	for i := 1; i < len(parts); i++ {
		name := strings.Join(parts[:i], "/")
		entry := t.inventory.entries[name]
		if entry == nil || !entry.directory() {
			return fail(ErrChanged)
		}
		leaf := parts[i-1]
		if err := entry.check(ctx, parent, leaf); err != nil {
			return fail(err)
		}
		var next *os.Root
		if t.store.inputSharing {
			next, err = openSharedInputDirectory(parent, leaf)
		} else {
			next, err = openInputDirectory(parent, leaf)
		}
		if err != nil {
			return fail(err)
		}
		id, idErr := DirectoryIdentity(next)
		if idErr != nil || id != entry.id() {
			return fail(errors.Join(ErrChanged, idErr, next.Close()))
		}
		closeErr := parent.Close()
		parent = next
		if closeErr != nil {
			return fail(closeErr)
		}
	}
	return parent, parts[len(parts)-1], nil
}

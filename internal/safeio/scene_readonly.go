package safeio

import (
	"context"
	"errors"
	"sort"
	"strings"
)

type sceneDirectoryProtection struct {
	entry   *sceneEntry
	restore func() error
	close   func() error
}

// ProtectDirectories makes the original, complete scene namespace read-only
// for an external metadata reader. File bytes keep their retained versions;
// a writer changing one in place is still rejected by the ordinary ledger.
// Only exact original directories are changed, never discovered SDK outputs.
func (t *PrivateTemp) ProtectDirectories(ctx context.Context) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if t.producer != nil || len(t.directoryProtection) != 0 || len(t.sceneReadGuards) != 0 {
		return ErrChanged
	}
	if err := t.checkInventoryLocked(ctx); err != nil {
		return err
	}
	t.traceSDKSceneLocked(ctx, "before-protect", true)
	if t.sdkWorkspace != "" {
		entry := t.inventory.entries[t.sdkWorkspace]
		if entry == nil || !entry.directory() {
			return ErrChanged
		}
		close, err := holdSceneWorkspace(t.created, t.sdkWorkspace, entry)
		if close != nil {
			t.sceneReadGuards = append(t.sceneReadGuards, close)
		}
		if err != nil {
			return err
		}
	}
	for _, entry := range t.inventory.entries {
		if entry.directory() {
			continue
		}
		close, err := protectSceneFileFromRemoval(entry)
		if close != nil {
			t.sceneReadGuards = append(t.sceneReadGuards, close)
		}
		if err != nil {
			return err
		}
	}
	names := make([]string, 0, len(t.inventory.entries))
	for name, entry := range t.inventory.entries {
		if entry.directory() && name != t.sdkWorkspace {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool { return strings.Count(names[i], "/") > strings.Count(names[j], "/") })
	for _, name := range append(names, ".") {
		entry := t.rootObject
		root := t.created
		if name != "." {
			entry = t.inventory.entries[name]
			var err error
			root, err = t.created.OpenRoot(name)
			if err != nil {
				return err
			}
		}
		file, err := root.Open(".")
		if name != "." {
			err = errors.Join(err, root.Close())
		}
		if err != nil {
			if file != nil {
				err = errors.Join(err, file.Close())
			}
			return err
		}
		id, err := publicationHandleID(file)
		if err != nil || id != entry.id() {
			return errors.Join(ErrChanged, err, file.Close())
		}
		protection, err := protectSceneDirectory(file, entry)
		if protection.close != nil {
			t.directoryProtection = append(t.directoryProtection, protection)
		}
		if err = errors.Join(err, file.Close()); err != nil {
			return err
		}
		if err := refreshSceneDirectory(entry); err != nil {
			return err
		}
	}
	if err := t.refreshSceneRoot(ctx); err != nil {
		return err
	}
	err := t.checkInventoryLocked(ctx)
	if err == nil {
		t.traceSDKSceneLocked(ctx, "protected-before-sdk", true)
	}
	return err
}

func refreshSceneDirectory(entry *sceneEntry) error {
	id, err := publicationHandleID(entry.file)
	if err != nil || id != entry.id() {
		return errors.Join(ErrChanged, err)
	}
	info, err := entry.file.Stat()
	if err != nil || !info.IsDir() {
		return errors.Join(ErrChanged, err)
	}
	metadata, err := observeMetadata(entry.file, info, id, MetadataObserve)
	if err != nil {
		return err
	}
	security, err := sceneSecurity(entry.file)
	if err != nil {
		return err
	}
	entry.info, entry.metadata, entry.security = info, metadata, security
	return nil
}

func (t *PrivateTemp) refreshSceneRoot(ctx context.Context) error {
	if err := t.rootObject.check(ctx, t.parent.root, t.name); err != nil {
		return err
	}
	version, err := t.parent.SelectMetadata(ctx, t.name, MetadataObserve)
	if err != nil {
		return err
	}
	facts, err := version.Facts()
	if err != nil || facts.NativeID != t.id || facts.Mode != t.rootObject.metadata.facts.Mode {
		return errors.Join(ErrChanged, err, version.Close())
	}
	old := t.version
	t.version = version
	if t.sandboxStore != nil {
		t.sandboxSecurity = t.inventory.entries[t.sandboxName].security
	}
	return errors.Join(old.Close(), t.rootObject.check(ctx, t.parent.root, t.name), t.refreshOwnedRootWitnesses())
}

func (t *PrivateTemp) refreshOwnedRootWitnesses() error {
	owned := map[string]bool{t.id: true}
	for _, entry := range t.inventory.entries {
		if entry.directory() {
			owned[entry.id()] = true
		}
	}
	for _, store := range []*Store{t.store, t.sandboxStore} {
		if store == nil {
			continue
		}
		store.inputLifetime.Lock()
		if store.inputRoot != nil {
			for index := range store.inputRoot.directories {
				original := &store.inputRoot.directories[index]
				if !owned[original.id] {
					continue
				}
				id, err := publicationHandleID(original.file)
				info, statErr := original.file.Stat()
				if err != nil || statErr != nil || id != original.id || !info.IsDir() {
					store.inputLifetime.Unlock()
					return errors.Join(ErrChanged, err, statErr)
				}
				original.info, original.mode = info, info.Mode()
			}
		}
		store.inputLifetime.Unlock()
	}
	return nil
}

// restoreSceneDirectories is reached only after a full unchanged-inventory
// check, with no live SDK writers. Retained controls restore original access
// on the same objects so ordinary exact-ledger cleanup can remove them.
func (t *PrivateTemp) restoreSceneDirectories(ctx context.Context) error {
	for i := len(t.directoryProtection) - 1; i >= 0; i-- {
		p := t.directoryProtection[i]
		if err := p.restore(); err != nil {
			return err
		}
		if err := refreshSceneDirectory(p.entry); err != nil {
			return err
		}
	}
	for _, p := range t.directoryProtection {
		if err := p.close(); err != nil {
			return err
		}
	}
	t.directoryProtection = nil
	return t.refreshSceneRoot(ctx)
}

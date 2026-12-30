package safeio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
)

// Each entry owns an original native handle. Names and declarations alone
// never join this inventory. Its mutex is independent from PrivateTemp.mu:
// Store writers can publish while CopyInput already owns that outer lock.
type sceneInventory struct {
	mu      sync.Mutex
	entries map[string]*sceneEntry
	err     error
	closed  bool
}
type sceneEntry struct {
	file     *os.File
	input    *retainedInput
	metadata metadataObservation
	info     fs.FileInfo
	security string
	link     *sceneLink
}

type sceneLink struct{ text string }

func (e *sceneEntry) close() error {
	if e.input != nil {
		return e.input.Close()
	}
	if e.file != nil {
		return e.file.Close()
	}
	return nil
}
func (e *sceneEntry) id() string      { return e.metadata.facts.NativeID }
func (e *sceneEntry) directory() bool { return e.metadata.facts.Kind == "directory" }
func (e *sceneEntry) check(ctx context.Context, parent *os.Root, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.link != nil {
		return checkSceneLink(ctx, parent, name, e)
	}
	id, err := publicationHandleID(e.file)
	if err != nil || id != e.id() {
		return errors.Join(ErrChanged, err)
	}
	if err := checkMetadataName(parent, name, &retainedObject{file: e.file, info: e.info, id: e.id()}, MetadataObserve); err != nil {
		return err
	}
	info, err := e.file.Stat()
	if err != nil {
		return err
	}
	current, err := observeMetadata(e.file, info, id, MetadataObserve)
	if err != nil {
		return err
	}
	if e.directory() {
		before := e.metadata.facts
		before.Size = current.facts.Size
		if before != current.facts {
			return ErrChanged
		}
	} else if err := e.input.check(ctx, parent, name, 64*1024*1024); err != nil {
		return err
	}
	security, err := sceneSecurity(e.file)
	if err != nil || security != e.security {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

func (s *Store) recordSceneDirectory(ctx context.Context, name string, original *os.Root) error {
	if s.sceneOwner == nil {
		return nil
	}
	id, err := DirectoryIdentity(original)
	if err != nil {
		return err
	}
	return s.recordScene(ctx, name, id, "", nil, true)
}
func (s *Store) recordSceneInput(ctx context.Context, name string, original *os.File, id, sha string) error {
	if s.sceneOwner == nil {
		return nil
	}
	actual, err := publicationHandleID(original)
	if err != nil || actual != id {
		return errors.Join(ErrChanged, err)
	}
	return s.recordScene(ctx, name, id, sha, original, false)
}
func (s *Store) recordScene(ctx context.Context, name, id, sha string, original *os.File, directory bool) (returned error) {
	ledger := &s.sceneOwner.inventory
	ledgerName := s.sceneLedgerPath(name)
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	if ledger.closed || ledger.err != nil {
		return errors.Join(ErrChanged, ledger.err)
	}
	if ledger.entries == nil {
		ledger.entries = map[string]*sceneEntry{}
	}
	if previous := ledger.entries[ledgerName]; previous != nil {
		if previous.id() == id {
			return nil
		}
		return ErrChanged // A new observed replacement cannot inherit creation.
	}
	defer func() {
		if returned != nil {
			ledger.err = errors.Join(ledger.err, returned)
		}
	}()
	if len(ledger.entries) >= 4096 {
		return errors.New("private scene inventory exceeds its bound")
	}
	parent, leaf, err := s.readParent(name)
	if err != nil {
		return err
	}
	defer parent.Close()
	entry := &sceneEntry{}
	fail := func(err error) error { return errors.Join(err, entry.close()) }
	if directory {
		entry.file, err = openMetadataObject(parent, leaf, true, MetadataPrivateOwned)
		if err != nil {
			return err
		}
	} else {
		_, entry.input, err = selectRetainedInput(ctx, parent, leaf, 64*1024*1024, InputAuthored)
		if err != nil {
			return err
		}
		entry.file = entry.input.file
		if entry.input.sha != sha {
			return fail(ErrChanged)
		}
	}
	actual, err := publicationHandleID(entry.file)
	if err != nil || actual != id {
		return fail(errors.Join(ErrChanged, err))
	}
	info, err := entry.file.Stat()
	if err != nil {
		return fail(err)
	}
	entry.info = info
	entry.metadata, err = observeMetadata(entry.file, info, id, MetadataObserve)
	if err != nil {
		return fail(err)
	}
	entry.security, err = sceneSecurity(entry.file)
	if err != nil {
		return fail(err)
	}
	if original != nil {
		current, err := publicationHandleID(original)
		if err != nil || current != id {
			return fail(errors.Join(ErrChanged, err))
		}
	}
	if err := entry.check(ctx, parent, leaf); err != nil {
		return fail(err)
	}
	ledger.entries[ledgerName] = entry
	return nil
}

func (s *Store) sceneLedgerPath(name string) string {
	if s.scenePrefix == "" {
		return name
	}
	return s.scenePrefix + "/" + name
}

// AcceptOutput validates ONE output against this scene's original creator
// inventory. Expected names/bytes and process completion do not prove creation:
// no discovered object or ancestor is enrolled here. Unknown outputs retain
// their scene; only the existing exact creator ledger can authorize Cleanup.
func (t *PrivateTemp) AcceptOutput(ctx context.Context, relative string, expected []byte) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if err := t.checkLocked(ctx); err != nil {
		return err
	}
	if t.producer != nil || t.inventory.closed || t.inventory.err != nil {
		return errors.Join(ErrChanged, t.inventory.err)
	}
	parts, err := components(relative)
	if err != nil || len(expected) > 64*1024*1024 {
		return errors.Join(ErrChanged, err)
	}
	entry := t.inventory.entries[relative]
	if entry == nil || entry.directory() || entry.input == nil || entry.link != nil ||
		entry.input.size != int64(len(expected)) || entry.input.sha != contentDigest(expected) {
		return ErrChanged
	}
	for index := 0; index < len(parts); index++ {
		name := strings.Join(parts[:index+1], "/")
		original := t.inventory.entries[name]
		if original == nil || index < len(parts)-1 && !original.directory() {
			return ErrChanged
		}
		parent, leaf, err := t.store.readParent(name)
		if err != nil {
			return err
		}
		if err := errors.Join(original.check(ctx, parent, leaf), parent.Close()); err != nil {
			return err
		}
	}
	return t.checkLocked(ctx)
}

// AcceptPreparedOutput accepts bytes written through an already scene-owned
// file. The native object identity, parent chain and private security facts
// must remain unchanged; only the recorded content version may advance.
// External SDKs therefore cannot create a new object and then enroll it after
// the fact. Unknown or replaced outputs remain governed by AcceptOutput.
func (t *PrivateTemp) AcceptPreparedOutput(ctx context.Context, relative string, expected []byte) error {
	return t.acceptPreparedOutput(ctx, relative, expected, false)
}

// AcceptPreparedOutputDuringProducer re-authenticates a declared SDK output
// while its process producer is still active. It is only for the producer's
// close boundary; unknown outputs and all other scene mutations remain blocked.
func (t *PrivateTemp) AcceptPreparedOutputDuringProducer(ctx context.Context, relative string, expected []byte) error {
	return t.acceptPreparedOutput(ctx, relative, expected, true)
}

func (t *PrivateTemp) acceptPreparedOutput(ctx context.Context, relative string, expected []byte, allowProducer bool) error {
	if t == nil {
		return ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	if err := t.checkRootIdentityLocked(ctx); err != nil {
		return fmt.Errorf("prepared output initial identity: %w", err)
	}
	if (!allowProducer && t.producer != nil) || t.inventory.closed || t.inventory.err != nil || len(expected) > 64*1024*1024 {
		return fmt.Errorf("prepared output scene state producer=%t closed=%t ledger=%v: %w", t.producer != nil, t.inventory.closed, t.inventory.err, ErrChanged)
	}
	parts, err := components(relative)
	if err != nil {
		return fmt.Errorf("prepared output components: %w", errors.Join(ErrChanged, err))
	}
	entry := t.inventory.entries[relative]
	if entry == nil || entry.directory() || entry.input == nil || entry.link != nil {
		return fmt.Errorf("prepared output missing ledger entry %s: %w", relative, ErrChanged)
	}
	for index := 0; index < len(parts)-1; index++ {
		name := strings.Join(parts[:index+1], "/")
		original := t.inventory.entries[name]
		if original == nil || index < len(parts)-1 && !original.directory() {
			return fmt.Errorf("prepared output missing parent ledger %s: %w", name, ErrChanged)
		}
		parent, leaf, err := t.store.readParent(name)
		if err != nil {
			return fmt.Errorf("prepared output parent open %s: %w", name, err)
		}
		if err := errors.Join(original.check(ctx, parent, leaf), parent.Close()); err != nil {
			return fmt.Errorf("prepared output parent check %s: %w", name, err)
		}
	}
	parent, leaf, err := t.store.readParent(relative)
	if err != nil {
		return fmt.Errorf("prepared output leaf open: %w", err)
	}
	raw, input, err := selectRetainedInput(ctx, parent, leaf, 64*1024*1024, InputAuthored)
	closeErr := parent.Close()
	if err = errors.Join(err, closeErr); err != nil {
		if input != nil {
			err = errors.Join(err, input.Close())
		}
		return fmt.Errorf("prepared output read %s: %w", relative, err)
	}
	if !bytes.Equal(raw, expected) {
		return fmt.Errorf("prepared output bytes %s: %w", relative, errors.Join(ErrChanged, input.Close()))
	}
	id, err := publicationHandleID(input.file)
	if err != nil || id != entry.id() {
		return fmt.Errorf("prepared output identity %s: %w", relative, errors.Join(ErrChanged, err, input.Close()))
	}
	info, err := input.file.Stat()
	if err != nil {
		return fmt.Errorf("prepared output stat %s: %w", relative, errors.Join(err, input.Close()))
	}
	metadata, err := observeMetadata(input.file, info, id, MetadataObserve)
	if err != nil {
		return fmt.Errorf("prepared output metadata %s: %w", relative, errors.Join(err, input.Close()))
	}
	security, err := sceneSecurity(input.file)
	if err != nil || security != entry.security {
		return fmt.Errorf("prepared output security %s: %w", relative, errors.Join(ErrChanged, err, input.Close()))
	}
	old := entry.input
	entry.input, entry.file, entry.info, entry.metadata = input, input.file, info, metadata
	entry.security = security
	if err := old.Close(); err != nil {
		return fmt.Errorf("prepared output close old %s: %w", relative, err)
	}
	if err := t.checkRootIdentityLocked(ctx); err != nil {
		return fmt.Errorf("prepared output root %s: %w", relative, err)
	}
	return nil
}

func (t *PrivateTemp) checkInventoryLocked(ctx context.Context) error {
	if err := t.checkLocked(ctx); err != nil {
		return err
	}
	if t.inventory.err != nil {
		return t.inventory.err
	}
	children := map[string][]string{".": {}}
	for name, entry := range t.inventory.entries {
		parent := path.Dir(name)
		children[parent] = append(children[parent], path.Base(name))
		if entry.directory() {
			if _, ok := children[name]; !ok {
				children[name] = nil
			}
		}
		root, leaf, err := t.store.readParent(name)
		if err != nil {
			return err
		}
		checkErr := entry.check(ctx, root, leaf)
		closeErr := root.Close()
		if err := errors.Join(checkErr, closeErr); err != nil {
			return fmt.Errorf("private scene original %q changed: %w", name, err)
		}
	}
	for directory, wanted := range children {
		var entries []fs.DirEntry
		var err error
		if directory == "." {
			entries, err = t.store.ReadRootDirBounded(ctx, 4096)
		} else {
			entries, err = t.store.ReadDirBounded(ctx, directory, 4096)
		}
		if err != nil {
			return err
		}
		actual := make([]string, 0, len(entries))
		for _, entry := range entries {
			actual = append(actual, entry.Name())
		}
		sort.Strings(actual)
		sort.Strings(wanted)
		if strings.Join(actual, "\x00") != strings.Join(wanted, "\x00") {
			return fmt.Errorf("private scene has an unknown or missing member in %q; entire scene retained: %w", directory, ErrChanged)
		}
	}
	return t.checkLocked(ctx)
}

func (t *PrivateTemp) closeInventory() (returned error) {
	t.inventory.mu.Lock()
	defer t.inventory.mu.Unlock()
	t.inventory.closed = true
	for _, entry := range t.inventory.entries {
		returned = errors.Join(returned, entry.close())
	}
	t.inventory.entries = nil
	return returned
}

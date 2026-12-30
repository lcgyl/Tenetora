//go:build windows

package safeio

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// WindowsReleaseStoreImage is supplied only after the caller has authenticated
// and sealed the complete bundle. The fixed receipt/current bytes are validated
// by nativeinstall; this writer supplies filesystem identity and transaction
// guarantees, and never treats a checksum as an executable signature.
type WindowsReleaseStoreImage struct {
	ReleaseID, ManifestSHA256          string
	Binary, Manifest, Receipt, Current []byte
	Previous                           *WindowsReleaseStorePrevious
	ReleaseProofs                      []*WindowsReleaseStoreReleaseProof
}

// WindowsReleaseStorePrevious pins the exact pre-inspection public objects.
// Only full native ownership inspection between selection and Check makes it
// an activation baseline; this type itself confers no executable trust.
type WindowsReleaseStorePrevious struct {
	session     *windowsStoreSession
	versions    []windowsStoreSlot
	directories map[string]windowsStoreDirectoryBefore
	lock        *MetadataVersion
}

func (s *Store) SelectWindowsReleaseStorePrevious(ctx context.Context) (p *WindowsReleaseStorePrevious, returned error) {
	t := &windowsStoreSession{store: s}
	selected, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return nil, err
	}
	t.selected = selected
	p = &WindowsReleaseStorePrevious{session: t}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, t.close())
		}
	}()
	for _, name := range windowsStorePaths {
		parent, leaf, err := t.parent(name)
		if errors.Is(err, fs.ErrNotExist) {
			p.versions = append(p.versions, windowsStoreSlot{Path: name})
			continue
		}
		if err != nil {
			return nil, err
		}
		id, err := windowsStoreDirectoryID(ctx, parent)
		if err != nil {
			return nil, err
		}
		f, err := windowsStoreRead(ctx, parent, leaf, 64*1024*1024)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		t.track(f)
		p.versions = append(p.versions, windowsStoreSlot{Path: name, ParentID: id, Before: f.version()})
	}
	if err := p.selectParents(ctx); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *WindowsReleaseStorePrevious) Close() error {
	if p == nil || p.session == nil {
		return nil
	}
	var err error
	if p.lock != nil {
		err = p.lock.Close()
		p.lock = nil
	}
	err = errors.Join(err, p.session.close())
	p.session = nil
	return err
}
func (p *WindowsReleaseStorePrevious) Check(ctx context.Context) error { return p.check(ctx, nil) }
func (p *WindowsReleaseStorePrevious) check(ctx context.Context, created map[string]string) error {
	if p == nil || p.session == nil {
		return ErrChanged
	}
	if err := p.session.selected.check(ctx); err != nil {
		return err
	}
	if err := p.checkParents(ctx, created); err != nil {
		return err
	}
	for _, f := range p.session.files {
		if err := f.check(ctx); err != nil {
			return err
		}
	}
	for _, slot := range p.versions {
		parent, leaf, err := p.session.parent(slot.Path)
		if errors.Is(err, fs.ErrNotExist) && !slot.Before.Present {
			continue
		}
		if err != nil {
			return err
		}
		f, err := windowsStoreExpected(ctx, parent, leaf, slot.Before)
		if f != nil {
			p.session.track(f)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type WindowsReleaseStoreOutcome struct {
	SourceVerified, TargetWrites, MaybeCreated, ReleasePublished, Published, Committed, Durable, RecoveryRequired, HandoffRequired bool
	Operation, RecordSHA, Phase, RecoveryPath                                                                                      string
	ReleaseProof                                                                                                                   *WindowsReleaseStoreReleaseProof `json:"-"`
	Creation                                                                                                                       windowsStoreCreationFacts
}
type WindowsReleaseStoreError struct {
	Outcome WindowsReleaseStoreOutcome
	Cause   error
}

func (e *WindowsReleaseStoreError) Error() string {
	return "Windows release-store " + e.Outcome.Phase + ": " + e.Cause.Error()
}
func (e *WindowsReleaseStoreError) Unwrap() error { return e.Cause }
func (e *WindowsReleaseStoreError) TargetWritesUncertain() bool {
	return e != nil && e.Outcome.MaybeCreated
}

type windowsStoreFile struct {
	parent    *os.Root
	name      string
	file      *os.File
	id        windowsIdentity
	raw       []byte
	closed    bool
	durable   *runtimePreparedNode
	finalized bool
}

func (f *windowsStoreFile) version() windowsStoreVersion {
	if f == nil {
		return windowsStoreVersion{}
	}
	return windowsStoreVersion{true, f.id.String(), contentDigest(f.raw), int64(len(f.raw))}
}
func (f *windowsStoreFile) close() error {
	if f == nil || f.closed {
		return nil
	}
	// The session tracks every file it opens or creates, so a caller holding
	// the same record may also close it. Closing is idempotent by identity.
	f.closed = true
	return f.file.Close()
}
func windowsStoreRead(ctx context.Context, parent *os.Root, name string, limit int64) (*windowsStoreFile, error) {
	file, id, err := windowsRuntimeReadOnly(ctx, parent, name, false)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*windowsStoreFile, error) { return nil, errors.Join(e, file.Close()) }
	info, err := file.Stat()
	if err != nil || info.Size() <= 0 || info.Size() > limit {
		return fail(errors.Join(ErrChanged, err))
	}
	raw := make([]byte, info.Size())
	if _, err = file.ReadAt(raw, 0); err != nil {
		return fail(err)
	}
	f := &windowsStoreFile{parent: parent, name: name, file: file, id: id, raw: raw}
	if err = f.check(ctx); err != nil {
		return fail(err)
	}
	return f, nil
}
func (f *windowsStoreFile) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id, err := windowsHandleIdentity(f.file, false)
	if err != nil || id != f.id {
		return errors.Join(ErrChanged, err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	if err = windowsValidatePrivate(f.file, user); err != nil {
		return err
	}
	if err = applyPublicationMode(f.file, 0600); err != nil {
		return err
	}
	if err = windowsStoreNamedID(f.parent, f.name, f.id.String()); err != nil {
		return err
	}
	node := &windowsRuntimeNode{file: f.file, id: f.id, content: f.raw}
	if _, err = windowsRuntimePreparedNode(node); err != nil {
		return err
	}
	info, err := f.file.Stat()
	if err != nil || info.Size() != int64(len(f.raw)) {
		return errors.Join(ErrChanged, err)
	}
	raw := make([]byte, len(f.raw))
	if _, err = f.file.ReadAt(raw, 0); err != nil || !bytes.Equal(raw, f.raw) {
		return errors.Join(ErrChanged, err)
	}
	return ctx.Err()
}
func windowsStoreCreate(ctx context.Context, parent *os.Root, name string, raw []byte) (*windowsStoreFile, error) {
	return windowsStoreCreateTracked(ctx, parent, name, "", raw, nil, nil)
}
func windowsStoreCreateTracked(ctx context.Context, parent *os.Root, name, relative string, raw []byte, facts *windowsStoreCreationFacts, hooks *windowsStoreHooks) (*windowsStoreFile, error) {
	if (len(raw) == 0 && relative != windowsStoreLock) || len(raw) > 64*1024*1024 {
		return nil, errors.New("invalid bounded store file")
	}
	var writer *os.File
	var id windowsIdentity
	var err error
	if facts == nil {
		writer, id, err = windowsCreatePrivateChild(ctx, parent, name, false)
	} else {
		writer, id, err = windowsStoreTrackedChild(ctx, parent, name, relative, false, facts, hooks)
	}
	if err != nil {
		return nil, err
	}
	f := &windowsStoreFile{parent: parent, name: name, file: writer, id: id, raw: bytes.Clone(raw)}
	fail := func(e error) (*windowsStoreFile, error) { return nil, errors.Join(e, f.close()) } // Unknown late-failure objects remain preserved.
	n, err := writer.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = syncHeldPublication(writer)
	}
	if err != nil {
		return fail(err)
	}
	node := &windowsRuntimeNode{parent: parent, name: name, file: writer, id: id, content: f.raw}
	if err = windowsRuntimeCloseWriter(ctx, node); err != nil {
		f.file = node.file
		return fail(err)
	}
	f.file = node.file
	if err = f.check(ctx); err != nil {
		return fail(err)
	}
	return f, nil
}
func windowsStoreExpected(ctx context.Context, parent *os.Root, name string, v windowsStoreVersion) (*windowsStoreFile, error) {
	f, err := windowsStoreRead(ctx, parent, name, 64*1024*1024)
	if !v.Present {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		if f != nil {
			err = errors.Join(ErrChanged, f.close())
		}
		if err == nil {
			err = ErrChanged
		}
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if f.version() != v {
		return nil, errors.Join(ErrChanged, f.close())
	}
	return f, nil
}
func windowsStoreMove(ctx context.Context, f *windowsStoreFile, to *os.Root, name string) error {
	if err := f.check(ctx); err != nil {
		return err
	}
	moved, err := windowsStoreNamespace(f.parent, to, f.name, name, f.file, f.id.String())
	if moved {
		f.parent, f.name = to, name
	}
	if err != nil {
		return err
	}
	return f.check(ctx)
}
func windowsStoreRemove(ctx context.Context, f *windowsStoreFile) error {
	if f == nil {
		return nil
	}
	if err := f.check(ctx); err != nil {
		return err
	}
	if err := windowsDisposeHeld(f.parent, f.name, f.file, f.id.String(), false); err != nil {
		return err
	}
	return windowsSyncDirectory(f.parent)
}
func windowsStoreDirectoryID(ctx context.Context, root *os.Root) (string, error) {
	file, id, err := windowsPinnedDirectory(root)
	if err != nil {
		return "", err
	}
	user, err := windowsCurrentUserSID()
	if err == nil {
		err = windowsValidatePrivate(file, user)
	}
	return id.String(), errors.Join(err, file.Close())
}

// PublishWindowsStoreRelease writes a complete private immutable image under a
// temporary name, flushes it, then exclusively renames its original directory.
// An incomplete/unknown staging object is preserved and reported; it is never
// promoted or silently adopted on a retry.
func (s *Store) publishWindowsStoreRelease(ctx context.Context, image WindowsReleaseStoreImage) (out WindowsReleaseStoreOutcome, returned error) {
	return s.publishWindowsStoreReleaseWithHooks(ctx, image, nil)
}

func (s *Store) publishWindowsStoreReleaseWithHooks(ctx context.Context, image WindowsReleaseStoreImage, hooks *windowsRuntimeHooks) (out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "release-stage"
	defer func() {
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	if !privateRuntimeRelease.MatchString(image.ReleaseID) || len(image.ReleaseID) <= 65 || image.ReleaseID[len(image.ReleaseID)-64:] != image.ManifestSHA256 || contentDigest(image.Manifest) != image.ManifestSHA256 || len(image.Binary) == 0 || len(image.Binary) > 64*1024*1024 {
		return out, errors.New("invalid sealed Windows release image")
	}
	parent, name, err := s.parent("releases/"+image.ReleaseID, false)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	if _, err = parent.Lstat(name); err == nil {
		return out, fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return out, err
	}
	// A prior attempt may have preserved a fully written staging directory
	// whose exclusive rename was refused. Recovery adopts that exact stage
	// only when its sealed bytes still match this request, then finishes the
	// deferred rename; a mismatched stage stays untouched for its own report.
	if recovered, handled, recoverErr := s.adoptWindowsReleaseStage(ctx, parent, name, image, hooks); handled || recoverErr != nil {
		return recovered, recoverErr
	}
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return out, err
	}
	tree := &windowsRuntimeTree{parent: selected}
	defer func() {
		out.TargetWrites = out.TargetWrites || len(tree.nodes) > 0
		out.MaybeCreated = out.MaybeCreated || tree.uncertain
	}()
	defer func() {
		if e := tree.close(); e != nil {
			out.Durable = false
			returned = errors.Join(returned, e)
		}
	}()
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return out, err
	}
	stage := ".tenetora-release-stage-" + hex.EncodeToString(nonce[:])
	out.RecoveryPath = "releases/" + stage
	root, err := tree.add(ctx, parent, stage, "", nil, true, true)
	if err != nil {
		return out, err
	}
	bin, err := tree.add(ctx, root.root, "bin", "bin", nil, true, true)
	if err != nil {
		return out, err
	}
	if _, err = tree.add(ctx, bin.root, "tenetora.exe", "bin/tenetora.exe", image.Binary, false, true); err != nil {
		return out, fmt.Errorf("release-stage binary add: %w", err)
	}
	if _, err = tree.add(ctx, root.root, "manifest.json", "manifest.json", image.Manifest, false, true); err != nil {
		return out, fmt.Errorf("release-stage manifest add: %w", err)
	}
	if err = tree.flush(ctx, nil, false); err != nil {
		return out, fmt.Errorf("release-stage flush: %w", err)
	}
	barrier, err := windowsStoreObservedRelease(ctx, tree, image.ReleaseID, tree.nodes[2], tree.nodes[3])
	if err != nil {
		return out, fmt.Errorf("release-stage barrier: %w", err)
	}
	rootID, err := windowsStoreDirectoryID(ctx, s.root)
	if err != nil {
		return out, err
	}
	out.ReleaseProof = &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: rootID}
	if err = tree.check(ctx); err != nil {
		return out, err
	}
	record, err := s.writeWindowsReleaseStage(ctx, parent, stage, image, tree)
	if err != nil {
		return out, err
	}
	defer func() { returned = errors.Join(returned, record.close()) }()
	moved, moveErr := tree.move(ctx, name, hooks)
	if moved {
		out.ReleasePublished = true
		out.RecoveryPath = "releases/" + name
		out.Phase = "release-published"
	}
	if moveErr != nil {
		return out, moveErr
	}
	if !moved {
		out.RecoveryPath = "releases/" + stage
		return out, errors.Join(moveErr, ErrChanged)
	}
	out.ReleasePublished = true
	out.RecoveryPath = "releases/" + name
	out.Phase = "release-published"
	if hooks != nil && hooks.afterPublish != nil {
		if err := hooks.afterPublish(); err != nil {
			return out, err
		}
	}
	if err := tree.check(ctx); err != nil {
		return out, err
	}
	if hooks != nil && hooks.beforeFlush != nil {
		if err := hooks.beforeFlush(true); err != nil {
			return out, err
		}
	}
	if err = windowsSyncDirectory(parent); err != nil {
		out.Durable = false
		return out, err
	}
	if err := tree.check(ctx); err != nil {
		return out, err
	}
	if err := windowsStoreRemove(ctx, record); err != nil {
		return out, err
	}
	if err := tree.check(ctx); err != nil {
		return out, err
	}
	out.Durable = true
	return out, nil
}

const windowsReleaseStagePrefix = ".tenetora-release-stage-"

const (
	windowsReleaseStageRecordFormat = "tenetora-release-stage-record-v2"
	windowsReleaseStageRecordPrefix = ".tenetora-release-stage-record-"
)

// windowsReleaseStageRecord proves a preserved staging directory was created
// by this publication for this exact request. The durable sidecar binds the
// original home/parent, native IDs, exact inventory and observed file barriers;
// prefix and matching payload bytes are never an adoption predicate.
type windowsReleaseStageRecord struct {
	Format         string                `json:"format"`
	ReleaseID      string                `json:"release_id"`
	ManifestSHA256 string                `json:"manifest_sha256"`
	ManifestDigest string                `json:"manifest_digest"`
	BinaryDigest   string                `json:"binary_digest"`
	Stage          string                `json:"stage"`
	Home           string                `json:"home"`
	HomeID         string                `json:"home_id"`
	ParentID       string                `json:"parent_id"`
	ParentSecurity string                `json:"parent_security"`
	Nodes          []runtimePreparedNode `json:"nodes"`
	Security       []string              `json:"security"`
}

// adoptWindowsReleaseStage finishes the exclusive rename of a preserved
// staging directory whose contents still match this exact request. It reports
// whether a stage was adopted; an unreadable or mismatched stage stays
// untouched so its own failure scene is preserved for reporting.
func (s *Store) adoptWindowsReleaseStage(ctx context.Context, parent *os.Root, name string, image WindowsReleaseStoreImage, hooks *windowsRuntimeHooks) (out WindowsReleaseStoreOutcome, handled bool, returned error) {
	for _, stage := range releaseStageCandidates(ctx, parent) {
		record, err := windowsStoreRead(ctx, parent, windowsReleaseStageRecordName(stage), 16384)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, false, err
		}
		var expected windowsReleaseStageRecord
		err = strictjson.DecodeFields(record.raw, &expected, "format", "release_id", "manifest_sha256", "manifest_digest", "binary_digest", "stage", "home", "home_id", "parent_id", "parent_security", "nodes", "security")
		if err != nil || expected.Format != windowsReleaseStageRecordFormat || expected.ReleaseID != image.ReleaseID {
			if err := record.close(); err != nil {
				return out, false, err
			}
			continue
		}
		defer func() { returned = errors.Join(returned, record.close()) }()
		handled = true
		out.RecoveryRequired = true
		out.Phase, out.RecoveryPath = "release-stage-recovery", "releases/"+stage
		var fields struct {
			Nodes []json.RawMessage `json:"nodes"`
		}
		if json.Unmarshal(record.raw, &fields) != nil || len(fields.Nodes) != 4 {
			return out, true, ErrChanged
		}
		for _, raw := range fields.Nodes {
			var node runtimePreparedNode
			if strictjson.DecodeFields(raw, &node, "path", "id", "sha256", "size", "write_time", "change_time", "attributes") != nil || !privateRuntimeNativeID.MatchString(node.ID) {
				return out, true, ErrChanged
			}
		}
		selected, err := selectWindowsCreationParent(ctx, parent)
		if err != nil {
			return out, true, err
		}
		tree := &windowsRuntimeTree{parent: selected}
		defer func() {
			if err := tree.close(); err != nil {
				out.Durable = false
				returned = errors.Join(returned, err)
			}
		}()
		originalHome, err := windowsStoreDirectoryID(ctx, s.root)
		if err != nil {
			return out, true, err
		}
		if expected.Home != s.Fingerprint() || expected.HomeID != originalHome || expected.ParentID != selected.id.String() || expected.ParentSecurity != selected.security || expected.Stage != stage ||
			expected.ManifestSHA256 != image.ManifestSHA256 || expected.ManifestDigest != contentDigest(image.Manifest) || expected.BinaryDigest != contentDigest(image.Binary) || len(expected.Nodes) != 4 || len(expected.Security) != 4 {
			return out, true, ErrChanged
		}
		root, err := tree.add(ctx, parent, stage, "", nil, true, false)
		if err != nil {
			return out, true, err
		}
		bin, err := tree.add(ctx, root.root, "bin", "bin", nil, true, false)
		if err != nil {
			return out, true, err
		}
		if _, err := tree.add(ctx, bin.root, "tenetora.exe", "bin/tenetora.exe", image.Binary, false, false); err != nil {
			return out, true, err
		}
		if _, err := tree.add(ctx, root.root, "manifest.json", "manifest.json", image.Manifest, false, false); err != nil {
			return out, true, err
		}
		for index, node := range tree.nodes {
			original := expected.Nodes[index]
			state, err := windowsRuntimePreparedNode(node)
			if err != nil || state != original || contentDigest([]byte(node.private)) != expected.Security[index] {
				return out, true, errors.Join(ErrChanged, err)
			}
			if !node.directory {
				node.durable = &original
			}
		}
		if err := tree.check(ctx); err != nil {
			return out, true, err
		}
		barrier, err := windowsStoreObservedRelease(ctx, tree, image.ReleaseID, tree.nodes[2], tree.nodes[3])
		if err != nil {
			return out, true, err
		}
		homeID, err := windowsStoreDirectoryID(ctx, s.root)
		if err != nil {
			return out, true, err
		}
		out.ReleaseProof = &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: homeID}
		moved, err := tree.move(ctx, name, hooks)
		if moved {
			out.ReleasePublished = true
			out.TargetWrites = true
			out.RecoveryRequired = true
			out.RecoveryPath = "releases/" + name
			out.Phase = "release-published"
		}
		if err != nil {
			return out, true, err
		}
		if !moved {
			return out, true, ErrChanged
		}
		if hooks != nil && hooks.afterPublish != nil {
			if err := hooks.afterPublish(); err != nil {
				return out, true, err
			}
		}
		if err := record.check(ctx); err != nil {
			return out, true, err
		}
		if err := tree.check(ctx); err != nil {
			return out, true, err
		}
		if hooks != nil && hooks.beforeFlush != nil {
			if err := hooks.beforeFlush(true); err != nil {
				return out, true, err
			}
		}
		if err := windowsSyncDirectory(parent); err != nil {
			return out, true, err
		}
		if err := windowsStoreRemove(ctx, record); err != nil {
			return out, true, err
		}
		if err := tree.check(ctx); err != nil {
			return out, true, err
		}
		out.Durable, out.RecoveryRequired = true, false
		return out, true, nil
	}
	return out, false, nil
}

func (s *Store) writeWindowsReleaseStage(ctx context.Context, parent *os.Root, stage string, image WindowsReleaseStoreImage, tree *windowsRuntimeTree) (*windowsStoreFile, error) {
	if err := tree.check(ctx); err != nil {
		return nil, err
	}
	homeID, err := windowsStoreDirectoryID(ctx, s.root)
	if err != nil {
		return nil, err
	}
	record := windowsReleaseStageRecord{Format: windowsReleaseStageRecordFormat, ReleaseID: image.ReleaseID, ManifestSHA256: image.ManifestSHA256, ManifestDigest: contentDigest(image.Manifest), BinaryDigest: contentDigest(image.Binary), Stage: stage, Home: s.Fingerprint(), HomeID: homeID, ParentID: tree.parent.id.String(), ParentSecurity: tree.parent.security}
	for _, node := range tree.nodes {
		state, err := windowsRuntimePreparedNode(node)
		if err != nil {
			return nil, err
		}
		if !node.directory && (node.durable == nil || *node.durable != state) {
			return nil, ErrChanged
		}
		record.Nodes = append(record.Nodes, state)
		record.Security = append(record.Security, contentDigest([]byte(node.private)))
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	file, err := windowsStoreCreate(ctx, parent, windowsReleaseStageRecordName(stage), raw)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(windowsSyncDirectory(parent), tree.check(ctx)); err != nil {
		return nil, errors.Join(err, file.close())
	}
	return file, nil
}

// releaseStageCandidates lists preserved in-progress staging directories in
// the release store, whose contents a matching recovery attempt may adopt.
func releaseStageCandidates(ctx context.Context, parent *os.Root) []string {
	entries, err := fs.ReadDir(parent.FS(), ".")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), windowsReleaseStagePrefix) && windowsStoreOperation.MatchString(strings.TrimPrefix(e.Name(), windowsReleaseStagePrefix)) {
			names = append(names, e.Name())
		}
	}
	return names
}

type windowsStoreSession struct {
	store           *Store
	state           *os.Root
	selected        *windowsCreationParent
	rootID, stateID string
	parents         []*os.Root
	files           []*windowsStoreFile
	creation        *windowsStoreCreationFacts
	createdParents  map[string]string
	hooks           *windowsStoreHooks
}

func (s *Store) windowsStoreSession(ctx context.Context, create bool) (*windowsStoreSession, error) {
	if create {
		return nil, errors.New("Windows store session creation requires its retained before selection")
	}
	state, err := s.OpenDirectory(windowsStoreDirectory)
	if err != nil {
		return nil, fmt.Errorf("session state dir: %w", err)
	}
	selected, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return nil, errors.Join(err, state.Close())
	}
	t := &windowsStoreSession{store: s, state: state, selected: selected}
	fail := func(e error) (*windowsStoreSession, error) { return nil, errors.Join(e, t.close()) }
	t.rootID, err = windowsStoreDirectoryID(ctx, s.root)
	if err != nil {
		return fail(err)
	}
	t.stateID, err = windowsStoreDirectoryID(ctx, state)
	if err != nil {
		return fail(err)
	}
	return t, nil
}
func (t *windowsStoreSession) close() error {
	var err error
	for _, f := range t.files {
		err = errors.Join(err, f.close())
	}
	for _, p := range t.parents {
		err = errors.Join(err, p.Close())
	}
	if t.state != nil {
		err = errors.Join(err, t.state.Close())
	}
	if t.selected != nil {
		err = errors.Join(err, t.selected.file.Close())
	}
	return err
}
func (t *windowsStoreSession) check(ctx context.Context) error {
	if err := t.selected.check(ctx); err != nil {
		return err
	}
	id, err := windowsStoreDirectoryID(ctx, t.store.root)
	if err != nil || id != t.rootID {
		return errors.Join(ErrChanged, err)
	}
	id, err = windowsStoreDirectoryID(ctx, t.state)
	if err != nil || id != t.stateID {
		return errors.Join(ErrChanged, err)
	}
	named, err := t.store.OpenDirectory(windowsStoreDirectory)
	if err != nil {
		return err
	}
	nid, err := DirectoryIdentity(named)
	err = errors.Join(err, named.Close())
	if err != nil || nid != t.stateID {
		return errors.Join(ErrChanged, err)
	}
	return nil
}
func (t *windowsStoreSession) parent(name string) (*os.Root, string, error) {
	p, n, e := t.store.parent(name, false)
	if e == nil {
		t.parents = append(t.parents, p)
	}
	return p, n, e
}
func (t *windowsStoreSession) track(f *windowsStoreFile) *windowsStoreFile {
	if f != nil {
		t.files = append(t.files, f)
	}
	return f
}
func (t *windowsStoreSession) readRecord(ctx context.Context) (windowsStoreRecord, *windowsStoreFile, error) {
	f, err := windowsStoreRead(ctx, t.state, "transaction.json", 262144)
	if err != nil {
		return windowsStoreRecord{}, nil, err
	}
	t.track(f)
	r, err := decodeWindowsStoreRecord(f.raw)
	if err != nil {
		return r, f, err
	}
	if r.Root != t.store.Fingerprint() || r.RootID != t.rootID || r.StateID != t.stateID {
		return r, f, ErrChanged
	}
	return r, f, t.check(ctx)
}
func windowsStoreImageMatches(r windowsStoreRecord, image WindowsReleaseStoreImage) bool {
	return r.ReleaseID == image.ReleaseID && r.ManifestSHA256 == image.ManifestSHA256 && r.WorkerSHA256 == contentDigest(image.Binary) && r.Slots[0].After.SHA256 == contentDigest(image.Binary) && r.Slots[1].After.SHA256 == contentDigest(image.Current) && r.Slots[2].After.SHA256 == contentDigest(image.Current) && r.Slots[3].After.SHA256 == contentDigest(image.Receipt)
}

func (s *Store) ActivateWindowsReleaseStore(ctx context.Context, image WindowsReleaseStoreImage, beforeActivate func() error) (out WindowsReleaseStoreOutcome, returned error) {
	return s.activateWindowsReleaseStore(ctx, image, beforeActivate, nil)
}

type windowsStoreHooks struct {
	beforeLock   func() error
	sealFlushed  func(context.Context, *windowsStoreFile) error
	transition   func(string) error
	afterClose   func() error
	beforeCreate func(string, *os.Root, string) error
	afterCreate  func(string) error
}

func (s *Store) activateWindowsReleaseStore(ctx context.Context, image WindowsReleaseStoreImage, beforeActivate func() error, hooks *windowsStoreHooks) (WindowsReleaseStoreOutcome, error) {
	return s.activateWindowsReleaseStoreControlled(ctx, image, beforeActivate, hooks, nil)
}
func (s *Store) activateWindowsReleaseStoreControlled(ctx context.Context, image WindowsReleaseStoreImage, beforeActivate func() error, hooks *windowsStoreHooks, controller *WindowsReleaseStoreController) (out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "session-select"
	if _, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority); ok && image.Previous == nil {
		out.RecoveryRequired = true
		out.RecoveryPath = windowsStoreTransaction
	}

	if err := s.requireNativeTransactionCreator(ctx); err != nil {
		return out, err
	}
	facts := windowsStoreCreationFacts{}
	defer func() {
		out.Creation = facts
		out.TargetWrites = out.TargetWrites || facts.hasCreated()
		out.MaybeCreated = out.MaybeCreated || facts.hasUncertain()
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated
			if out.RecoveryPath == "" {
				out.RecoveryPath = facts.recoveryPath()
			}
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	var t *windowsStoreSession
	var err error
	if controller != nil {
		if controller.store != s {
			return out, ErrChanged
		}
		if err = controller.check(ctx); err != nil {
			return out, err
		}
		t = controller.session
		facts = controller.facts
	} else if image.Previous != nil {
		if err = image.Previous.Check(ctx); err != nil {
			return out, err
		}
		t, facts, err = s.prepareWindowsStoreSession(ctx, image.Previous, hooks)
	} else {
		t, err = s.windowsStoreSession(ctx, false)
	}
	if err != nil {
		if facts.hasUncertain() {
			out.Phase = "session-creation-unconfirmed"
		} else if facts.hasCreated() {
			out.Phase = "session-created-unfinished"
		}
		return out, err
	}
	t.creation, t.hooks = &facts, hooks
	defer func() {
		if controller != nil {
			controller.facts = facts
			controller.session.creation = &controller.facts
		}
	}()
	defer func() {
		if controller != nil {
			return
		}
		closeErr := t.close()
		if hooks != nil && hooks.afterClose != nil {
			closeErr = errors.Join(closeErr, hooks.afterClose())
		}
		if err := closeErr; err != nil {
			out.Durable = false
			out.RecoveryRequired = true
			returned = errors.Join(returned, err)
		}
	}()
	if controller == nil {
		if hooks != nil && hooks.beforeLock != nil {
			if e := hooks.beforeLock(); e != nil {
				return out, e
			}
		}
		release, e := s.LockExisting(ctx, windowsStoreLock)
		if e != nil {
			return out, e
		}
		defer func() {
			if e := release(); e != nil {
				out.Durable = false
				out.RecoveryRequired = true
				returned = errors.Join(returned, e)
			}
		}()
	}
	r, journal, err := t.readRecord(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		if image.Previous == nil {
			return out, errors.New("Windows activation requires its exact inspected baseline")
		}
		if err = image.Previous.check(ctx, t.createdParents); err != nil {
			return out, err
		}
		out.Phase = "prepare-candidates"
		r, journal, err = t.prepare(ctx, image)
		if journal != nil && r.Operation != "" {
			out.Operation, out.RecordSHA = r.Operation, contentDigest(journal.raw)
			out.ReleasePublished = true
		}

	} else if err == nil && !windowsStoreImageMatches(r, image) {
		err = errors.New("pending Windows activation belongs to another explicitly requested source; preserved")
	}
	if err != nil {
		return out, err
	}
	out.Operation, out.RecordSHA = r.Operation, contentDigest(journal.raw)
	out.ReleasePublished = true
	if err := t.verifyTransaction(ctx, r, journal); err != nil {
		out.RecoveryRequired = true
		out.Phase = "native-record-unconfirmed"
		return out, err
	}

	if beforeActivate != nil {
		if err = beforeActivate(); err != nil {
			return out, err
		}
	}
	return t.activate(ctx, r, journal, hooks)
}
func (t *windowsStoreSession) prepare(ctx context.Context, image WindowsReleaseStoreImage) (windowsStoreRecord, *windowsStoreFile, error) {
	var r windowsStoreRecord
	if a, ok := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority); ok && a.Issue == nil {
		return r, nil, errors.New("original native transaction creator required at creation boundary; scene preserved")
	}
	if err := t.check(ctx); err != nil {
		return r, nil, err
	}
	entries, err := t.store.ReadDirBounded(ctx, windowsStoreDirectory, 3)
	if err != nil {
		return r, nil, err
	}
	for _, e := range entries {
		if e.Name() != "lock" && e.Name() != "store.json" {
			return r, nil, errors.New("unreferenced Windows activation control object preserved")
		}
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return r, nil, err
	}
	owner, err := windowsStoreOwner()
	if err != nil {
		return r, nil, err
	}
	r = windowsStoreRecord{Format: windowsStoreFormat, Operation: hex.EncodeToString(nonce[:]), Root: t.store.Fingerprint(), RootID: t.rootID, StateID: t.stateID, ReleaseID: image.ReleaseID, ManifestSHA256: image.ManifestSHA256, OwnerPID: owner.pid, OwnerCreated: owner.created}
	wp, wn, err := t.parent("releases/" + image.ReleaseID + "/bin/tenetora.exe")
	if err != nil {
		return r, nil, err
	}
	worker, err := windowsStoreRead(ctx, wp, wn, 64*1024*1024)
	if err != nil {
		return r, nil, err
	}
	t.track(worker)
	if !bytes.Equal(worker.raw, image.Binary) {
		return r, nil, ErrChanged
	}
	r.WorkerID, r.WorkerSHA256 = worker.id.String(), contentDigest(worker.raw)
	r.Releases, err = t.releaseBarriers(ctx, image)
	if err != nil {
		return r, nil, err
	}
	raws := [][]byte{image.Binary, image.Current, image.Current, image.Receipt}
	for n, name := range windowsStorePaths {
		parent, leaf, err := t.parent(name)
		if err != nil {
			return r, nil, err
		}
		pid, err := windowsStoreDirectoryID(ctx, parent)
		if err != nil {
			return r, nil, err
		}
		old, err := windowsStoreRead(ctx, parent, leaf, 64*1024*1024)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return r, nil, err
		}
		t.track(old)
		slot := windowsStoreSlot{Path: name, ParentID: pid, Before: old.version()}
		if image.Previous == nil || len(image.Previous.versions) != 5 {
			return r, nil, ErrChanged
		}
		baseline := image.Previous.versions[n]
		if baseline.Before != slot.Before || baseline.ParentID != "" && baseline.ParentID != slot.ParentID {
			return r, nil, ErrChanged
		}
		if n == 4 {
			settled := windowsStoreSettlement{windowsStoreFormat, r.Operation, r.Root, r.RootID, r.StateID, r.ReleaseID, r.ManifestSHA256, r.Slots, r.Releases}
			raw, err := json.Marshal(settled)
			if err != nil {
				return r, nil, err
			}
			raws = append(raws, raw)
		}
		candidate, err := windowsStoreCreateTracked(ctx, t.state, windowsStoreAux(n, false), windowsStoreDirectory+"/"+windowsStoreAux(n, false), raws[n], t.creation, t.hooks)
		if err != nil {
			return r, nil, err
		}
		t.track(candidate)
		slot.After = candidate.version()
		r.Slots = append(r.Slots, slot)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return r, nil, err
	}
	if _, err = decodeWindowsStoreRecord(raw); err != nil {
		return r, nil, err
	}
	journal, err := windowsStoreCreateTracked(ctx, t.state, "transaction.json", windowsStoreTransaction, raw, t.creation, t.hooks)
	if err != nil {
		return r, nil, err
	}
	t.track(journal)
	if err = windowsSyncDirectory(t.state); err != nil {
		return r, journal, err
	}
	if err := t.check(ctx); err != nil {
		return r, journal, err
	}
	if err := t.issueTransaction(ctx, r, journal); err != nil {
		return r, journal, err
	}
	return r, journal, nil
}
func (t *windowsStoreSession) activate(ctx context.Context, r windowsStoreRecord, journal *windowsStoreFile, hooks *windowsStoreHooks) (out WindowsReleaseStoreOutcome, returned error) {
	sealFlushed := windowsStoreSealFlushed
	if hooks != nil && hooks.sealFlushed != nil {
		sealFlushed = hooks.sealFlushed
	}
	out = WindowsReleaseStoreOutcome{TargetWrites: true, ReleasePublished: true, RecoveryRequired: true, Operation: r.Operation, RecordSHA: contentDigest(journal.raw), Phase: "activation-validate"}
	step := func(phase string) error {
		out.Phase = phase
		if hooks != nil && hooks.transition != nil {
			return hooks.transition(phase)
		}
		return ctx.Err()
	}
	if err := t.check(ctx); err != nil {
		return out, err
	}
	if err := t.verifyTransaction(ctx, r, journal); err != nil {
		return out, err
	}
	if err := t.clearHandoff(ctx, r, contentDigest(journal.raw), false); err != nil {
		return out, err
	}
	for _, b := range r.Releases {
		if err := t.checkReleaseBarrier(ctx, b); err != nil {
			return out, err
		}
	}
	out.SourceVerified = true
	// Validate the entire fixed before/after namespace before changing any name.
	for n, slot := range r.Slots {
		if n == 3 || n == 4 {
			p, leaf, e := t.parent(slot.Path)
			if e == nil {
				f, re := windowsStoreRead(ctx, p, leaf, 64*1024*1024)
				if re == nil {
					t.track(f)
					if f.version() == slot.After {
						if n == 3 {
							out.Published = true
						}
						if n == 4 {
							out.Committed = true
						}
					}
				}
			}
		}
		if err := t.checkSlot(ctx, n, slot, false); err != nil {
			return out, err
		}
	}
	for n, slot := range r.Slots {
		if n == 3 || n == 4 {
			if err := t.prefixAfter(ctx, r, n); err != nil {
				return out, err
			}
		}
		if err := step("activate-" + path.Base(slot.Path)); err != nil {
			return out, err
		}
		parent, leaf, err := t.parent(slot.Path)
		if err != nil {
			return out, err
		}
		pid, err := windowsStoreDirectoryID(ctx, parent)
		if err != nil || pid != slot.ParentID {
			return out, errors.Join(ErrChanged, err)
		}
		actual, err := windowsStoreRead(ctx, parent, leaf, 64*1024*1024)
		if err == nil && actual.version() == slot.After {
			t.track(actual)
			if n == 3 {
				out.Published = true
			}
			if n == 4 {
				out.Committed = true
			}
			if err = sealFlushed(ctx, actual); err != nil {
				if n == 0 && (errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.ERROR_ACCESS_DENIED)) {
					out.HandoffRequired = true
					out.Phase = "handoff-confirm-image"
				}
				return out, err
			}
			if err = windowsStoreFinalSeal(ctx, actual); err != nil {
				return out, err
			}
			continue
		}
		if actual != nil {
			t.track(actual)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, err
		}
		if actual != nil {
			if actual.version() != slot.Before {
				return out, ErrChanged
			}
			if err = windowsStoreMove(ctx, actual, t.state, windowsStoreAux(n, true)); err != nil {
				if n == 0 && (errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.ERROR_ACCESS_DENIED)) {
					out.HandoffRequired = true
					out.Phase = "handoff-required"
				}
				return out, err
			}
			if err = windowsSyncDirectory(parent); err != nil {
				return out, err
			}
			if err = windowsSyncDirectory(t.state); err != nil {
				return out, err
			}
		}
		candidate, err := windowsStoreExpected(ctx, t.state, windowsStoreAux(n, false), slot.After)
		if err != nil {
			return out, err
		}
		t.track(candidate)
		if err = windowsStoreMove(ctx, candidate, parent, leaf); err != nil {
			if candidate.parent == parent && candidate.name == leaf {
				if n == 3 {
					out.Published = true
				}
				if n == 4 {
					out.Committed = true
				}
				return out, err
			}
			// Restore only the recorded old native object into an actually absent
			// public name. Never replace a foreign name to manufacture rollback.
			if slot.Before.Present {
				prior, pe := windowsStoreExpected(context.WithoutCancel(ctx), t.state, windowsStoreAux(n, true), slot.Before)
				if pe == nil {
					t.track(prior)
					pe = windowsStoreMove(context.WithoutCancel(ctx), prior, parent, leaf)
				}
				err = errors.Join(err, pe)
			}
			return out, err
		}
		if n == 3 {
			out.Published = true
		}
		if n == 4 {
			out.Committed = true
		}
		if err = sealFlushed(ctx, candidate); err != nil {
			if n == 0 && (errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.ERROR_ACCESS_DENIED)) {
				out.HandoffRequired = true
				out.Phase = "handoff-confirm-image"
			}
			return out, err
		}
		if err = windowsStoreFinalSeal(ctx, candidate); err != nil {
			return out, err
		}
		if err = step("barrier-" + path.Base(slot.Path)); err != nil {
			return out, err
		}
		if err = windowsSyncDirectory(parent); err != nil {
			return out, err
		}
		if err = windowsSyncDirectory(t.state); err != nil {
			return out, err
		}
	}
	out.Published, out.Committed = true, true
	if err := step("activation-committed"); err != nil {
		return out, err
	}
	for n, slot := range r.Slots {
		if err := t.checkSlot(ctx, n, slot, true); err != nil {
			return out, err
		}
	}
	for n, slot := range r.Slots {
		old, err := windowsStoreExpected(ctx, t.state, windowsStoreAux(n, true), slot.Before)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		t.track(old)
		if old != nil {
			if err = windowsStoreRemove(ctx, old); err != nil {
				if n == 0 && (errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.ERROR_ACCESS_DENIED)) {
					out.HandoffRequired = true
					out.Phase = "handoff-retire-image"
					// The old executable is the running parent's mapped image; a
					// mapped section blocks its removal until that process exits.
					// The deferred activation is exactly for this case: the
					// handoff worker completes the retire after the parent ends.
					out.Durable = false
					return out, &WindowsReleaseStoreError{Outcome: out, Cause: err}
				}
				return out, err
			}
		}
	}
	if err := step("activation-cleanup"); err != nil {
		return out, err
	}
	if err := t.clearHandoff(ctx, r, contentDigest(journal.raw), true); err != nil {
		return out, err
	}
	if err := journal.check(ctx); err != nil {
		return out, err
	}
	if err := t.verifyTransaction(ctx, r, journal); err != nil {
		return out, err
	}
	if err := t.issueFinal(ctx, r, journal); err != nil {
		return out, err
	}
	if err := windowsStoreRemove(ctx, journal); err != nil {
		return out, err
	}
	if err := windowsSyncDirectory(t.state); err != nil {
		return out, err
	}
	if err := step("final-root-barrier"); err != nil {
		return out, err
	}
	if err := windowsSyncDirectory(t.store.root); err != nil {
		return out, err
	}
	if err := t.check(ctx); err != nil {
		return out, err
	}
	if _, configured := ctx.Value(windowsStoreTransactionAuthorityKey{}).(WindowsStoreTransactionAuthority); configured {
		if err := t.finalControlInventory(ctx, false); err != nil {
			return out, err
		}
	}
	out.Durable, out.RecoveryRequired, out.Phase = true, false, "activation-durable"
	return out, nil
}
func (t *windowsStoreSession) checkSlot(ctx context.Context, n int, slot windowsStoreSlot, committed bool) error {
	parent, leaf, err := t.parent(slot.Path)
	if err != nil {
		return err
	}
	pid, err := windowsStoreDirectoryID(ctx, parent)
	if err != nil || pid != slot.ParentID {
		return errors.Join(ErrChanged, err)
	}
	public, pe := windowsStoreRead(ctx, parent, leaf, 64*1024*1024)
	if public != nil {
		t.track(public)
	}
	if pe != nil && !errors.Is(pe, fs.ErrNotExist) {
		return pe
	}
	candidate, ce := windowsStoreRead(ctx, t.state, windowsStoreAux(n, false), 64*1024*1024)
	if candidate != nil {
		t.track(candidate)
	}
	if ce != nil && !errors.Is(ce, fs.ErrNotExist) {
		return ce
	}
	old, oe := windowsStoreRead(ctx, t.state, windowsStoreAux(n, true), 64*1024*1024)
	if old != nil {
		t.track(old)
	}
	if oe != nil && !errors.Is(oe, fs.ErrNotExist) {
		return oe
	}
	if old != nil && old.version() != slot.Before {
		return ErrChanged
	}
	if candidate != nil && candidate.version() != slot.After {
		return ErrChanged
	}
	if public != nil && public.version() == slot.After {
		if candidate != nil {
			return ErrChanged
		}
		return nil
	}
	if committed {
		return ErrChanged
	}
	if candidate == nil {
		return ErrChanged
	}
	if public == nil {
		if slot.Before.Present && old == nil {
			return ErrChanged
		}
		return nil
	}
	if public.version() != slot.Before || old != nil {
		return ErrChanged
	}
	return nil
}

// InspectWindowsReleaseStoreControl accepts only the terminal fixed record and
// verifies the public objects it names. A pending record is never success.
func (s *Store) InspectWindowsReleaseStoreControl(ctx context.Context) (returned error) {
	t, err := s.windowsStoreSession(ctx, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, t.close()) }()
	entries, err := s.ReadDirBounded(ctx, windowsStoreDirectory, 3)
	if err != nil {
		return err
	}
	if len(entries) != 2 || entries[0].Name() != "lock" || entries[1].Name() != "store.json" {
		return errors.New("Windows activation has pending or foreign control entries")
	}
	state, err := windowsStoreRead(ctx, t.state, "store.json", 262144)
	if err != nil {
		return err
	}
	t.track(state)
	r, err := decodeWindowsStoreSettlement(state.raw)
	if err != nil {
		return err
	}
	if r.Root != s.Fingerprint() || r.RootID != t.rootID || r.StateID != t.stateID {
		return ErrChanged
	}
	for _, slot := range r.Slots {
		p, n, err := t.parent(slot.Path)
		if err != nil {
			return err
		}
		id, err := windowsStoreDirectoryID(ctx, p)
		if err != nil || id != slot.ParentID {
			return errors.Join(ErrChanged, err)
		}
		f, err := windowsStoreExpected(ctx, p, n, slot.After)
		if err != nil {
			return err
		}
		t.track(f)
		if slot.Path == "current" {
			var p struct {
				Format         string `json:"format"`
				ReleaseID      string `json:"release_id"`
				ManifestSHA256 string `json:"manifest_sha256"`
			}
			if strictjson.DecodeFields(f.raw, &p, "format", "release_id", "manifest_sha256") != nil || p.Format != "tenetora-native-current-v1" || p.ReleaseID != r.ReleaseID || p.ManifestSHA256 != r.ManifestSHA256 {
				return ErrChanged
			}
		}
	}
	for _, b := range r.Releases {
		if err := t.checkReleaseBarrier(ctx, b); err != nil {
			return err
		}
	}
	return t.check(ctx)
}

func windowsStoreSealFlushed(ctx context.Context, f *windowsStoreFile) error {
	f.durable = nil
	f.finalized = false
	if err := f.check(ctx); err != nil {
		return err
	}
	node := &windowsRuntimeNode{file: f.file, id: f.id, content: f.raw}
	before, err := windowsRuntimePreparedNode(node)
	if err != nil {
		return err
	}
	if err = syncHeldPublication(f.file); err != nil {
		return err
	}
	after, err := windowsRuntimePreparedNode(node)
	if err != nil || after != before {
		return errors.Join(ErrChanged, err)
	}
	reader, id, err := windowsRuntimeReadOnly(ctx, f.parent, f.name, true)
	if err != nil {
		return err
	}
	if id != f.id {
		return errors.Join(ErrChanged, reader.Close())
	}
	previous := f.file
	f.file = reader
	if err = previous.Close(); err != nil {
		return err
	}
	actual, err := windowsRuntimePreparedNode(&windowsRuntimeNode{file: f.file, id: f.id, content: f.raw})
	if err != nil || actual != before {
		return errors.Join(ErrChanged, err)
	}
	if err := f.check(ctx); err != nil {
		return err
	}
	f.durable = &actual
	return nil
}

// A finalized public leaf is no longer renamed by this transaction. Retaining
// deny-WRITE and deny-DELETE sharing across the other public publications makes
// their final coherence observable without claiming one atomic multi-file swap.
func windowsStoreFinalSeal(ctx context.Context, f *windowsStoreFile) (returned error) {
	if err := f.check(ctx); err != nil {
		return err
	}
	parent, _, err := windowsPinnedDirectory(f.parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	guard, err := windowsOpenLeaf(parent, f.name, 0x00120089, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ, nil)
	if err != nil {
		return err
	}
	id, err := windowsHandleIdentity(guard, false)
	if err != nil || id != f.id {
		return errors.Join(ErrChanged, err, guard.Close())
	}
	previous := f.file
	f.file = guard
	if err = previous.Close(); err != nil {
		return err
	}
	if err := f.check(ctx); err != nil {
		return err
	}
	f.finalized = true
	return nil
}
func (t *windowsStoreSession) prefixAfter(ctx context.Context, r windowsStoreRecord, count int) error {
	for n := 0; n < count; n++ {
		if err := t.checkSlot(ctx, n, r.Slots[n], true); err != nil {
			return err
		}
	}
	return nil
}

// windowsReleaseStageRecordName is the sidecar name for one stage nonce. It
// lives beside the stage in the release store root so the published release
// tree keeps exactly the two immutable members its verifier requires.
func windowsReleaseStageRecordName(stage string) string {
	return windowsReleaseStageRecordPrefix + strings.TrimPrefix(stage, windowsReleaseStagePrefix) + ".json"
}

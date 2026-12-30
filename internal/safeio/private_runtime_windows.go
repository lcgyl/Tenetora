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
	"runtime"
	"sort"
	"strings"
	"syscall"
)

// These fault seams are same-package only. No CLI, environment or serialized
// field can install a hook in a production runtime publication.
type windowsRuntimeHooks struct {
	afterStage     func(string) error
	afterPublish   func() error
	beforeFlush    func(bool) error
	afterFileFlush func(string) error
	beforeRename   func(string) error
	afterRename    func() error
}

// WindowsRuntimePublication is persisted only by the owning machine journal.
// Its digest binds original native inventory; a path/manifest alone cannot
// authorize a preserved stage after process restart.
type WindowsRuntimePublication struct{ RootID, Stage, StageSHA256 string }
type freshWindowsRuntimeAuthorization func(WindowsRuntimePublication) error

type windowsRuntimeNode struct {
	parent    *os.Root
	name      string
	relative  string
	file      *os.File
	id        windowsIdentity
	root      *os.Root
	content   []byte
	directory bool
	durable   *runtimePreparedNode // Native version observed across the actual file barrier.
	removed   bool
	private   string
}

type windowsRuntimeTree struct {
	afterNodeCreated   func(*windowsRuntimeNode) // Same-package fault seam; nil in production.
	parent             *windowsCreationParent
	nodes              []*windowsRuntimeNode // Parents precede children.
	uncertain          bool                  // A create returned no original handle; never adopt by name.
	confirmationResume *windowsV2CopyResume
	preparedCreated    bool
	confirmation       bool // Only the fixed execution tree is certified; caller inspects auxiliary state.
	closed             bool // Handles are physically closed; close is idempotent.
	closeErr           error
	detached           bool // Descendant handles are closed; every check reauthenticates them.
	namespacePin       bool // Original root grants DELETE and denies DELETE sharing.
	preserve           bool // The machine journal may hold an issued original-stage proof.
}

// PublishPrivateRuntime is the narrow fresh native-runtime namespace writer.
// It never changes the generic write, move or remove gate. Its fixed private
// tree has no links, loose skills, commands, extension points or user files.
// beforeActivate is a bounded caller cancellation/fault seam, not authority to
// select a different destination; all original identities are fenced after it.
func (s *Store) PublishPrivateRuntime(ctx context.Context, name string, image PrivateRuntimeImage, beforeActivate func() error) (PrivateRuntimeOutcome, error) {
	return s.publishPrivateRuntime(ctx, name, image, beforeActivate, nil)
}

func (s *Store) publishPrivateRuntime(ctx context.Context, name string, image PrivateRuntimeImage, beforeActivate func() error, hooks *windowsRuntimeHooks) (out PrivateRuntimeOutcome, returned error) {
	return s.publishPrivateRuntimeAuthorized(ctx, name, image, beforeActivate, hooks, nil)
}

func (s *Store) publishPrivateRuntimeAuthorized(ctx context.Context, name string, image PrivateRuntimeImage, beforeActivate func() error, hooks *windowsRuntimeHooks, authorize freshWindowsRuntimeAuthorization) (out PrivateRuntimeOutcome, returned error) {
	if err := operationSupported(ctx, privateDirectoryOperation, 0700); err != nil {
		return out, err
	}
	if _, err := windowsLeaf(name); err != nil {
		return out, err
	}
	sealed, err := sealPrivateRuntimeImage(image)
	if err != nil {
		return out, err
	}
	parent, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return out, err
	}
	tree := &windowsRuntimeTree{parent: parent}
	var releaseGate func() error
	defer func() {
		if releaseGate != nil {
			returned = mergeCompletion(returned, releaseGate())
			releaseGate = nil
		}
		if returned != nil {
			out.Durable = false
		}
		if returned != nil && out.Stage != "" && !out.Published {
			if tree.uncertain || tree.preserve {
				out.RecoveryRequired = true
			} else if err := tree.cleanup(context.WithoutCancel(ctx)); err != nil {
				out.RecoveryRequired = true
				returned = errors.Join(returned, err)
			}
		}
		if err := tree.close(); err != nil {
			out.Durable = false
			out.RecoveryRequired = out.Stage != ""
			returned = errors.Join(returned, err)
		}
		if returned != nil {
			returned = &PrivateRuntimeError{Outcome: out, Cause: returned}
		}
	}()
	release, err := fixedGate(ctx, s.root, true)
	if err != nil {
		return out, err
	}
	releaseGate = release
	if err := parent.check(ctx); err != nil {
		return out, err
	}
	if _, err := s.root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = fs.ErrExist
		}
		return out, err // Existing empty/foreign directories are never adopted.
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return out, err
	}
	out.Stage = ".tenetora-runtime-stage-" + hex.EncodeToString(nonce[:])
	if err := tree.load(ctx, s.root, out.Stage, sealed, true); err != nil {
		return out, fmt.Errorf("runtime tree load: %w", err)
	}
	if hooks != nil && hooks.afterStage != nil {
		if err := hooks.afterStage(out.Stage); err != nil {
			return out, err
		}
	}
	if err := tree.flush(ctx, hooks, false); err != nil {
		return out, fmt.Errorf("runtime tree flush: %w", err)
	}
	// The prepared record is written only after the original four file
	// barriers. It binds their full IDs and closed-writer native versions, so
	// a running copy can later confirm the remaining namespace barrier.
	if err := tree.writePrepared(ctx); err != nil {
		return out, fmt.Errorf("runtime prepared record: %w", err)
	}
	if err := tree.flushDirectories(ctx); err != nil {
		return out, fmt.Errorf("runtime directory flush: %w", err)
	}
	root := tree.nodes[0]
	var publication WindowsRuntimePublication
	if authorize != nil {
		// The machine journal is in this same parent. It must be able to
		// append a durable authorization while the stage handles stay live.
		if err := tree.check(ctx); err != nil {
			return out, err
		}
		stageSHA, err := tree.stageProof(ctx)
		if err != nil {
			return out, err
		}
		publication = WindowsRuntimePublication{RootID: root.id.String(), Stage: out.Stage, StageSHA256: stageSHA}
		releaseErr := releaseGate()
		releaseGate = nil
		if releaseErr != nil {
			return out, releaseErr
		}
		var authorizationErr error
		if beforeActivate != nil {
			authorizationErr = beforeActivate()
		}
		if authorizationErr == nil {
			tree.preserve = true
			authorizationErr = authorize(publication)
		}
		releaseGate, err = fixedGate(ctx, s.root, true)
		if err != nil {
			tree.uncertain = true
			return out, errors.Join(authorizationErr, err)
		}
		if authorizationErr != nil {
			return out, authorizationErr
		}
	} else if beforeActivate != nil {
		if err := beforeActivate(); err != nil {
			return out, err
		}
	}
	if err := tree.check(ctx); err != nil {
		return out, fmt.Errorf("runtime pre-rename check: %w", err)
	}
	moved, moveErr := tree.move(ctx, name, hooks)
	if moved {
		out.Published, out.RecoveryRequired, out.Stage = true, true, name
	}
	if moveErr != nil {
		return out, fmt.Errorf("runtime rename: %w", moveErr)
	}
	if !moved {
		return out, ErrChanged
	}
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
	// All subtree files/directories were flushed while stage roots still had
	// their original names. After the rename only the still-named original
	// parent needs the publication barrier; stale Root.Name is never reused.
	if err := windowsSyncDirectory(s.root); err != nil {
		return out, fmt.Errorf("runtime parent sync: %w", err)
	}
	if err := tree.check(ctx); err != nil {
		return out, fmt.Errorf("runtime final check: %w", err)
	}
	out.Durable, out.RecoveryRequired = true, false
	return out, nil
}

func (t *windowsRuntimeTree) stageProof(ctx context.Context) (string, error) {
	if err := t.check(ctx); err != nil {
		return "", err
	}
	if len(t.nodes) != 10 {
		return "", ErrChanged
	}
	value := struct {
		ParentID, ParentSecurity string
		Nodes                    []runtimePreparedNode
		Security                 []string
	}{ParentID: t.parent.id.String(), ParentSecurity: t.parent.security}
	for _, node := range t.nodes {
		facts, err := windowsRuntimePreparedNode(node)
		if err != nil {
			return "", err
		}
		value.Nodes = append(value.Nodes, facts)
		value.Security = append(value.Security, contentDigest([]byte(node.private)))
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return contentDigest(raw), nil
}

// ResumeWindowsReleaseStoreFresh consumes only a machine-issued original
// continuation. No prefix scanning, new creation or reconstructed identity is
// allowed; all original bytes/security/native versions/inventory must match.
func (s *Store) ResumeWindowsReleaseStoreFresh(ctx context.Context, name string, image PrivateRuntimeImage, proof WindowsRuntimePublication, check func() error) (out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "fresh-runtime-resume"
	out.RecoveryRequired = true
	out.RecoveryPath = proof.Stage
	defer func() {
		if returned != nil {
			out.Durable = false
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	if check == nil || !privateRuntimeNativeID.MatchString(proof.RootID) || !windowsStoreDigest.MatchString(proof.StageSHA256) || !strings.HasPrefix(proof.Stage, ".tenetora-runtime-stage-") || !windowsStoreOperation.MatchString(strings.TrimPrefix(proof.Stage, ".tenetora-runtime-stage-")) {
		return out, ErrChanged
	}
	sealed, err := sealPrivateRuntimeImage(image)
	if err != nil {
		return out, err
	}
	if _, err := s.root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return out, errors.Join(ErrChanged, err)
	}
	parent, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return out, err
	}
	tree := &windowsRuntimeTree{parent: parent, preserve: true}
	defer func() {
		if err := tree.close(); err != nil {
			out.Durable = false
			returned = errors.Join(returned, err)
		}
	}()
	if err := tree.load(ctx, s.root, proof.Stage, sealed, false); err != nil {
		return out, err
	}
	if tree.nodes[0].id.String() != proof.RootID {
		return out, ErrChanged
	}
	actual, err := tree.stageProof(ctx)
	if err != nil || actual != proof.StageSHA256 {
		return out, errors.Join(ErrChanged, err)
	}
	if err := tree.confirmPrepared(ctx, nil); err != nil {
		return out, err
	}
	if err := check(); err != nil {
		return out, err
	}
	actual, err = tree.stageProof(ctx)
	if err != nil || actual != proof.StageSHA256 {
		return out, errors.Join(ErrChanged, err)
	}
	moved, err := tree.move(ctx, name, nil)
	if moved {
		out.Published = true
		out.ReleasePublished = true
		out.TargetWrites = true
		out.RecoveryPath = name
	}
	if err != nil {
		return out, err
	}
	if !moved {
		return out, ErrChanged
	}
	if err := windowsSyncDirectory(s.root); err != nil {
		return out, err
	}
	if err := tree.check(ctx); err != nil {
		return out, err
	}
	out.Durable = true
	out.RecoveryRequired = false
	return out, nil
}

// ConfirmPrivateRuntime is mutation-side durability confirmation for an exact
// same-release repeat. Caller inspection is necessary but insufficient: this
// method independently selects private original full-IDs, exact bytes and
// fixed inventory. A prepared record additionally binds native file change
// versions to real earlier file barriers; subtree/parent barriers still run.
// It never deletes, repairs, adopts links, or executes an existing home.
func (s *Store) ConfirmPrivateRuntime(ctx context.Context, name string, image PrivateRuntimeImage) (PrivateRuntimeOutcome, error) {
	return s.confirmPrivateRuntime(ctx, name, image, nil)
}

func (s *Store) confirmPrivateRuntime(ctx context.Context, name string, image PrivateRuntimeImage, hooks *windowsRuntimeHooks) (out PrivateRuntimeOutcome, returned error) {
	if err := operationSupported(ctx, privatePublicationOperation, 0600); err != nil {
		return out, err
	}
	if _, err := windowsLeaf(name); err != nil {
		return out, err
	}
	sealed, err := sealPrivateRuntimeImage(image)
	if err != nil {
		return out, err
	}
	parent, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return out, err
	}
	tree := &windowsRuntimeTree{parent: parent, confirmation: true}
	var releaseGate func() error
	defer func() {
		if err := tree.close(); err != nil {
			out.Durable = false
			returned = errors.Join(returned, err)
		}
		if returned != nil {
			out.RecoveryRequired = out.Published
			returned = &PrivateRuntimeError{Outcome: out, Cause: returned}
		}
		if releaseGate != nil {
			returned = mergeCompletion(returned, releaseGate())
			releaseGate = nil
		}
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = true
		}
	}()
	release, err := fixedGate(ctx, s.root, true)
	if err != nil {
		return out, err
	}
	releaseGate = release
	if err := parent.check(ctx); err != nil {
		return out, err
	}
	out.Published, out.RecoveryRequired, out.Stage = true, true, name
	if err := tree.load(ctx, s.root, name, sealed, false); err != nil {
		return out, err
	}
	if err := tree.confirmPrepared(ctx, hooks); err != nil {
		return out, err
	}
	if err := windowsSyncDirectory(s.root); err != nil {
		return out, err
	}
	if err := tree.check(ctx); err != nil {
		return out, err
	}
	out.Durable, out.RecoveryRequired = true, false
	return out, nil
}

func (t *windowsRuntimeTree) add(ctx context.Context, parent *os.Root, name, relative string, content []byte, directory, create bool) (*windowsRuntimeNode, error) {
	if err := t.parent.check(ctx); err != nil {
		return nil, err
	}
	var file *os.File
	var id windowsIdentity
	var err error
	if create {
		file, id, err = windowsCreatePrivateChild(ctx, parent, name, directory)
	} else if len(t.nodes) == 0 {
		// The existing runtime child must be private; its already-selected
		// ordinary profile parent need not have the child's protected DACL.
		// Do not relax windowsPrivateAt's private-parent contract for this.
		file, err = windowsOpenLeaf(t.parent.file, name, 0x00120089, windowsFileOpen, windowsDirectoryFile, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
		if err == nil {
			id, err = windowsHandleIdentity(file, true)
		}
		if err == nil {
			var user *syscall.SID
			user, err = windowsCurrentUserSID()
			if err == nil {
				err = windowsValidatePrivate(file, user)
			}
		}
		if err != nil && file != nil {
			err = errors.Join(err, file.Close())
			file = nil
		}
	} else if directory {
		file, id, err = windowsPrivateAt(ctx, parent, name, true, false)
	} else {
		// Existing image sections permit read access. Selecting executable
		// bytes must never request FILE_WRITE_DATA or FILE_APPEND_DATA.
		file, id, err = windowsRuntimeReadOnly(ctx, parent, name, false)
	}
	if err != nil {
		// Creation primitives deliberately retain unknown late-failure state.
		// No later name selection can reconstruct their original ownership.
		t.uncertain = create
		return nil, err
	}
	node := &windowsRuntimeNode{parent: parent, name: name, relative: relative, file: file, id: id, content: content, directory: directory}
	t.nodes = append(t.nodes, node)
	if create && t.afterNodeCreated != nil {
		t.afterNodeCreated(node)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return nil, err
	}
	node.private, err = windowsPrivateObjectState(syscall.Handle(file.Fd()), 1, user, 0x001f01ff)
	if err != nil {
		return nil, err
	}
	if directory {
		node.root, err = windowsOpenCreatedRoot(ctx, parent, name, file, id)
	} else if create {
		_, err = file.Write(content)
		if err == nil {
			err = syncHeldPublication(file)
		}
		if err == nil {
			err = windowsRuntimeCloseWriter(ctx, node)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := t.checkNode(ctx, node); err != nil {
		return nil, err
	}
	return node, nil
}

func (t *windowsRuntimeTree) load(ctx context.Context, parent *os.Root, name string, image PrivateRuntimeImage, create bool) error {
	root, err := t.add(ctx, parent, name, "", nil, true, create)
	if err != nil {
		return err
	}
	bin, err := t.add(ctx, root.root, "bin", "bin", nil, true, create)
	if err != nil {
		return err
	}
	releases, err := t.add(ctx, root.root, "releases", "releases", nil, true, create)
	if err != nil {
		return err
	}
	release, err := t.add(ctx, releases.root, image.ReleaseID, "releases/"+image.ReleaseID, nil, true, create)
	if err != nil {
		return err
	}
	payload, err := t.add(ctx, release.root, "bin", release.relative+"/bin", nil, true, create)
	if err != nil {
		return err
	}
	for _, item := range []struct {
		parent  *windowsRuntimeNode
		name    string
		content []byte
	}{{payload, "tenetora.exe", image.Binary}, {release, "manifest.json", image.Manifest}, {bin, "tenetora.exe", image.Binary}, {root, "runtime-installation.json", image.Receipt}} {
		if _, err := t.add(ctx, item.parent.root, item.name, strings.TrimPrefix(item.parent.relative+"/"+item.name, "/"), item.content, false, create); err != nil {
			return err
		}
	}
	if !create {
		if err := t.readPrepared(ctx); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return t.check(ctx)
}

func (t *windowsRuntimeTree) checkNode(ctx context.Context, node *windowsRuntimeNode) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	actual, err := windowsHandleIdentity(node.file, node.directory)
	if err != nil || actual != node.id {
		return errors.Join(ErrChanged, err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return err
	}
	profile, err := windowsPrivateObjectState(syscall.Handle(node.file.Fd()), 1, user, 0x001f01ff)
	if err != nil || node.private != "" && profile != node.private {
		return errors.Join(ErrChanged, err)
	}
	parent, err := t.nativeParent(node)
	if err != nil {
		return err
	}
	if err := windowsCheckNativeName(parent, node.name, node.id.String()); err != nil {
		return err
	}
	if !node.directory {
		if err := applyPublicationMode(node.file, 0600); err != nil {
			return err
		}
		if node.durable != nil {
			current, err := windowsRuntimePreparedNode(node)
			if err != nil || current != *node.durable {
				return errors.Join(ErrChanged, err)
			}
		}
		info, err := node.file.Stat()
		if err != nil || info.Size() != int64(len(node.content)) {
			return errors.Join(ErrChanged, err)
		}
		raw := make([]byte, len(node.content))
		if _, err := node.file.ReadAt(raw, 0); err != nil || !bytes.Equal(raw, node.content) {
			return errors.Join(ErrChanged, err)
		}
	}
	return mutationContext(ctx)
}

func (t *windowsRuntimeTree) check(ctx context.Context) error {
	if t != nil && t.confirmationResume != nil {
		if err := t.confirmationResume.check(ctx); err != nil {
			return err
		}
	}
	if t == nil || t.closed || t.parent == nil {
		return ErrChanged
	}
	if t.detached {
		opened, err := t.reopen(ctx)
		if err != nil {
			return err
		}
		return errors.Join(opened.check(ctx), opened.closeDescendants())
	}
	if err := t.parent.check(ctx); err != nil {
		return err
	}
	for _, node := range t.nodes {
		if node.removed {
			continue
		}
		if err := t.checkNode(ctx, node); err != nil {
			return err
		}
		if !node.directory {
			continue
		}
		var expected []string
		for _, child := range t.nodes {
			if child != node && !child.removed && parentRelativeOf(child.relative) == node.relative {
				expected = append(expected, child.name)
			}
		}
		parent, err := t.nativeParent(node)
		if err != nil {
			return err
		}
		file, err := windowsOpenLeaf(parent, node.name, 0x00120089, windowsFileOpen, windowsDirectoryFile,
			syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
		if err != nil {
			return err
		}
		actualID, err := windowsHandleIdentity(file, true)
		if err != nil || actualID != node.id {
			return errors.Join(ErrChanged, err, file.Close())
		}
		entries, readErr := file.ReadDir(len(expected) + 2)
		closeErr := file.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > len(expected)+1 {
			return errors.Join(ErrChanged, readErr, closeErr)
		}
		var actual []string
		for _, entry := range entries {
			// Mutable state is outside the fixed execution tree. Only the
			// existing named private state directory is ignored here; the
			// nativeinstall caller checks its bounded domain inventory before
			// and after confirmation. Its timestamps/bytes never attest files.
			if t.confirmation && node == t.nodes[0] && entry.Name() == "state" {
				state, err := windowsOpenLeaf(node.file, "state", 0x00120089, windowsFileOpen, windowsDirectoryFile,
					syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
				if err != nil {
					return err
				}
				user, err := windowsCurrentUserSID()
				if err == nil {
					err = windowsValidatePrivate(state, user)
				}
				if err := errors.Join(err, state.Close()); err != nil {
					return err
				}
				continue
			}
			if r := t.confirmationResume; r != nil && t.confirmation && node.relative == "releases" && entry.Name() == r.proof.ReleaseID {
				if len(t.nodes) < 3 || t.nodes[0].id.String() != r.proof.HomeID || node.id.String() != r.proof.ParentID {
					return ErrChanged
				}
				if err := r.check(ctx); err != nil {
					return err
				}
				continue
			}
			actual = append(actual, entry.Name())
		}
		sort.Strings(actual)
		sort.Strings(expected)
		if strings.Join(actual, "\x00") != strings.Join(expected, "\x00") {
			return ErrChanged
		}
	}
	if t.confirmationResume != nil {
		if err := t.confirmationResume.check(ctx); err != nil {
			return err
		}
	}
	return t.parent.check(ctx)
}

func (t *windowsRuntimeTree) flush(ctx context.Context, hooks *windowsRuntimeHooks, published bool) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if hooks != nil && hooks.beforeFlush != nil {
		if err := hooks.beforeFlush(published); err != nil {
			return err
		}
	}
	for _, node := range t.nodes {
		if !node.directory {
			if err := t.flushFile(ctx, node); err != nil {
				return err
			}
			if hooks != nil && hooks.afterFileFlush != nil {
				if err := hooks.afterFileFlush(node.relative); err != nil {
					return err
				}
			}
		}
	}
	return t.flushDirectories(ctx)
}

func (t *windowsRuntimeTree) flushDirectories(ctx context.Context) error {
	for i := len(t.nodes) - 1; i >= 0; i-- {
		if node := t.nodes[i]; node.directory {
			if err := t.check(ctx); err != nil {
				return err
			}
			if err := windowsSyncDirectory(node.root); err != nil {
				return err
			}
		}
	}
	return t.check(ctx)
}

func (t *windowsRuntimeTree) cleanup(ctx context.Context) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	// Check the complete original inventory before consuming any member, then
	// release only Go Root wrappers; every native object remains retained.
	if err := t.check(ctx); err != nil {
		return err
	}
	if t.detached {
		opened, err := t.reopen(ctx)
		if err != nil {
			return err
		}
		for index := 1; index < len(t.nodes); index++ {
			t.nodes[index].file = opened.nodes[index].file
		}
		t.detached = false
	}
	if err := t.closeRoots(); err != nil {
		return err
	}
	for i := len(t.nodes) - 1; i >= 0; i-- {
		node := t.nodes[i]
		if err := t.check(ctx); err != nil {
			return err
		}
		parent, err := t.nativeParent(node)
		if err != nil {
			return err
		}
		var disposeErr error
		if node == t.nodes[0] && t.namespacePin {
			disposeErr = windowsDisposeNativeOriginal(parent, node.name, node.file, node.id.String(), node.directory, "")
		} else {
			disposeErr = windowsDisposeHeldNativeProfile(parent, node.name, node.file, node.id.String(), node.directory, "")
		}
		if disposeErr != nil {
			return disposeErr
		}
		node.removed = true
		if node == t.nodes[0] && t.namespacePin {
			file := node.file
			node.file = nil
			if err := file.Close(); err != nil {
				return err
			}
		}
		if err := windowsCheckNativeAbsent(parent, node.name); err != nil {
			return err
		}
	}
	if err := t.parent.check(ctx); err != nil {
		return err
	}
	return windowsSyncDirectory(t.parent.root)
}

func (t *windowsRuntimeTree) close() (returned error) {
	if t.closed {
		return t.closeErr
	}
	t.closed = true
	for i := len(t.nodes) - 1; i >= 0; i-- {
		if t.nodes[i].root != nil {
			returned = errors.Join(returned, t.nodes[i].root.Close())
		}
		if t.nodes[i].file != nil {
			returned = errors.Join(returned, t.nodes[i].file.Close())
		}
	}
	if t.parent != nil {
		returned = errors.Join(returned, t.parent.file.Close())
	}
	runtime.KeepAlive(t)
	t.closeErr = returned
	return returned
}

// Close only Go's directory wrappers, which do not share DELETE. The original
// native handles, sealed bytes, private DACL and native parent edges survive.
func (t *windowsRuntimeTree) closeRoots() (returned error) {
	for i := len(t.nodes) - 1; i >= 0; i-- {
		if root := t.nodes[i].root; root != nil {
			t.nodes[i].root = nil
			returned = errors.Join(returned, root.Close())
		}
	}
	return returned
}

func (t *windowsRuntimeTree) nativeParent(node *windowsRuntimeNode) (*os.File, error) {
	if t == nil || t.parent == nil || len(t.nodes) == 0 || node == nil || node.removed {
		return nil, ErrChanged
	}
	if node == t.nodes[0] {
		return t.parent.file, nil
	}
	relative := parentRelativeOf(node.relative)
	for _, parent := range t.nodes {
		if parent.directory && !parent.removed && parent.relative == relative {
			return parent.file, nil
		}
	}
	return nil, ErrChanged
}

func (t *windowsRuntimeTree) move(ctx context.Context, name string, hooks *windowsRuntimeHooks) (bool, error) {
	return t.moveTo(ctx, t.parent, name, hooks)
}

// The destination is another already selected original parent. The complete
// tree remains bound to original IDs and versions through the native move.
// On success the tree owns destination; the caller must not close it twice.
func (t *windowsRuntimeTree) moveTo(ctx context.Context, destination *windowsCreationParent, name string, hooks *windowsRuntimeHooks) (bool, error) {
	if destination == nil {
		return false, ErrChanged
	}
	if err := destination.check(ctx); err != nil {
		return false, err
	}
	if err := t.check(ctx); err != nil {
		return false, err
	}
	if len(t.nodes) == 0 {
		return false, ErrChanged
	}
	if err := t.closeRoots(); err != nil {
		return false, err
	}
	root := t.nodes[0]
	// Windows denies directory rename while any descendant object is open.
	// Retain a deny-DELETE namespace handle to the original root before closing
	// descendants, then reauthenticate their original IDs, bytes and versions.
	guard, err := windowsOpenLeaf(t.parent.file, root.name, 0x00130089, windowsFileOpen, windowsDirectoryFile,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil)
	if err != nil {
		return false, fmt.Errorf("original root namespace guard: %w", err)
	}
	id, err := windowsHandleIdentity(guard, true)
	if err != nil || id != root.id {
		return false, errors.Join(ErrChanged, err, guard.Close())
	}
	previous := root.file
	root.file = guard
	t.namespacePin = true
	if err := previous.Close(); err != nil {
		return false, err
	}
	if err := t.check(ctx); err != nil {
		return false, err
	}
	if err := t.closeDescendants(); err != nil {
		return false, err
	}
	t.detached = true
	if hooks != nil && hooks.beforeRename != nil {
		if err := hooks.beforeRename(root.name); err != nil {
			return false, err
		}
	}
	if err := t.check(ctx); err != nil {
		return false, err
	}
	if err := destination.check(ctx); err != nil {
		return false, err
	}
	source := t.parent
	moved, err := windowsRenameOriginal(source.file, destination.file, root.name, name, root.file, root.id.String())
	if moved {
		root.name = name // Monotonic namespace fact, even on post-syscall errors.
		t.parent = destination
		if source != destination {
			err = errors.Join(err, source.file.Close())
		}
		if hooks != nil && hooks.afterRename != nil {
			err = errors.Join(err, hooks.afterRename())
		}
	}
	return moved, errors.Join(err, t.check(ctx))
}

func (t *windowsRuntimeTree) closeDescendants() (returned error) {
	for index := len(t.nodes) - 1; index > 0; index-- {
		if file := t.nodes[index].file; file != nil {
			t.nodes[index].file = nil
			returned = errors.Join(returned, file.Close())
		}
	}
	return returned
}

// No pathname or new ID replaces an original witness. The root remains pinned
// while the complete reopened inventory is compared with original observations.
func (t *windowsRuntimeTree) reopen(ctx context.Context) (*windowsRuntimeTree, error) {
	if err := t.parent.check(ctx); err != nil {
		return nil, err
	}
	opened := &windowsRuntimeTree{parent: t.parent, confirmation: t.confirmation}
	for index, node := range t.nodes {
		copy := *node
		copy.root = nil
		if index > 0 && !node.removed {
			parent, err := opened.nativeParent(&copy)
			if err != nil {
				return nil, errors.Join(err, opened.closeDescendants())
			}
			options := uint32(windowsNonDirectory)
			if node.directory {
				options = windowsDirectoryFile
			}
			file, err := windowsOpenLeaf(parent, node.name, 0x00120089, windowsFileOpen, options,
				syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
			if err != nil {
				return nil, errors.Join(ErrChanged, err, opened.closeDescendants())
			}
			copy.file = file
		}
		opened.nodes = append(opened.nodes, &copy)
	}
	if err := opened.check(ctx); err != nil {
		return nil, errors.Join(err, opened.closeDescendants())
	}
	return opened, nil
}

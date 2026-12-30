package safeio

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// This reader is private to the fixed runtime tree. The generic Windows writer
// remains unchanged. Denying WRITE sharing seals current managed file versions;
// it does not deny image execution or select an alternate launcher topology.
func windowsRuntimeReadOnly(ctx context.Context, parent *os.Root, name string, seal bool) (*os.File, windowsIdentity, error) {
	return windowsRuntimeReadOnlyChecked(ctx, parent, name, seal, nil)
}

func windowsRuntimeReadOnlyChecked(ctx context.Context, parent *os.Root, name string, seal bool, hooks *windowsCreationHooks) (reader *os.File, identity windowsIdentity, returned error) {
	var zero windowsIdentity
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	pinned, _, err := windowsPinnedDirectory(parent)
	if err != nil {
		return nil, zero, err
	}
	defer func() {
		if closeErr := windowsCloseOwnedParent(pinned, "read-only-parent", hooks); closeErr != nil {
			returned = errors.Join(returned, closeErr)
			if reader != nil {
				returned = errors.Join(returned, reader.Close())
				reader = nil
				identity = windowsIdentity{}
			}
		}
	}()
	share := uint32(syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE)
	if seal {
		share &^= syscall.FILE_SHARE_WRITE
	}
	file, err := windowsOpenLeaf(pinned, name, 0x00120089, windowsFileOpen, windowsNonDirectory, share, nil)
	if err != nil {
		return nil, zero, err
	}
	id, err := windowsHandleIdentity(file, false)
	if err == nil {
		var user *syscall.SID
		user, err = windowsCurrentUserSID()
		if err == nil {
			err = windowsValidatePrivate(file, user)
		}
	}
	if err != nil {
		return nil, zero, errors.Join(err, file.Close())
	}
	return file, id, nil
}

// Close the last writer owned by this operation before recording its native
// last-write/change state. A retained read handle keeps the original object
// alive while the writer closes; a later name can only match that full ID.
func windowsRuntimeCloseWriter(ctx context.Context, node *windowsRuntimeNode) error {
	reader, id, err := windowsRuntimeReadOnly(ctx, node.parent, node.name, false)
	if err != nil {
		return err
	}
	if id != node.id {
		return errors.Join(ErrChanged, reader.Close())
	}
	writer := node.file
	node.file = reader
	return writer.Close()
}

func windowsRuntimeSealNode(ctx context.Context, node *windowsRuntimeNode) error {
	if node.directory {
		return nil
	}
	reader, id, err := windowsRuntimeReadOnly(ctx, node.parent, node.name, true)
	if err != nil {
		return err
	}
	if id != node.id {
		return errors.Join(ErrChanged, reader.Close())
	}
	previous := node.file
	node.file = reader
	return previous.Close()
}

// FileBasicInfo intentionally omits access time from the certificate. Loading
// an image or reading its bytes may change access time; auxiliary state may
// change directory times. Managed file writes change LastWriteTime/ChangeTime.
// Full IDs, all fixed bytes, private DACLs and names are checked separately.
type windowsRuntimeBasicInfo struct {
	CreationTime, AccessTime, WriteTime, ChangeTime int64
	Attributes                                      uint32
	Padding                                         uint32
}

func windowsRuntimePreparedNode(node *windowsRuntimeNode) (runtimePreparedNode, error) {
	state := runtimePreparedNode{Path: node.relative, ID: node.id.String()}
	if node.directory {
		return state, nil
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(node.file.Fd()), &info); err != nil {
		return state, err
	}
	// Additional hard-link names can mutate the same file outside this fixed
	// namespace. The original publisher creates single-link private files.
	if info.NumberOfLinks != 1 {
		return state, ErrChanged
	}
	proc, err := windowsProc("kernel32.dll", "GetFileInformationByHandleEx")
	if err != nil {
		return state, err
	}
	var basic windowsRuntimeBasicInfo
	ok, _, callErr := proc.Call(node.file.Fd(), 0, uintptr(unsafe.Pointer(&basic)), unsafe.Sizeof(basic)) // FileBasicInfo
	runtime.KeepAlive(node.file)
	if ok == 0 {
		return state, windowsBOOLFailure(callErr)
	}
	if basic.WriteTime <= 0 || basic.ChangeTime <= 0 {
		return state, errors.New("native runtime file change version is unavailable")
	}
	state.SHA256, state.Size = contentDigest(node.content), int64(len(node.content))
	state.WriteTime, state.ChangeTime, state.Attributes = basic.WriteTime, basic.ChangeTime, basic.Attributes
	return state, nil
}

// The native version must be identical before/after the actual flush and
// remain identical after all writers are excluded. A write-and-restore during
// the flush-to-seal gap may preserve bytes, but cannot inherit the old barrier.
func (t *windowsRuntimeTree) flushFile(ctx context.Context, node *windowsRuntimeNode) error {
	if err := t.checkNode(ctx, node); err != nil {
		return err
	}
	before, err := windowsRuntimePreparedNode(node)
	if err != nil {
		return err
	}
	if err := syncHeldPublication(node.file); err != nil {
		return err
	}
	after, err := windowsRuntimePreparedNode(node)
	if err != nil || before != after {
		return errors.Join(ErrChanged, err)
	}
	if err := t.checkNode(ctx, node); err != nil {
		return err
	}
	node.durable = &after
	return nil
}

func (t *windowsRuntimeTree) preparedNodes(ctx context.Context) ([]runtimePreparedNode, error) {
	if len(t.nodes) < 9 || len(t.nodes) > 10 {
		return nil, ErrChanged
	}
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	nodes := make([]runtimePreparedNode, 0, 9)
	for _, node := range t.nodes[:9] {
		state, err := windowsRuntimePreparedNode(node)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, state)
	}
	return nodes, nil
}

func (t *windowsRuntimeTree) sealFiles(ctx context.Context) error {
	for _, node := range t.nodes[:9] {
		if err := windowsRuntimeSealNode(ctx, node); err != nil {
			return err
		}
	}
	return t.check(ctx)
}

func (t *windowsRuntimeTree) writePrepared(ctx context.Context) error {
	if err := t.sealFiles(ctx); err != nil {
		return err
	}
	selected, err := t.preparedNodes(ctx)
	if err != nil {
		return err
	}
	for index, node := range t.nodes[:9] {
		if !node.directory && (node.durable == nil || *node.durable != selected[index]) {
			return ErrChanged
		}
	}
	raw, err := encodeRuntimePrepared(t.parent.id.String(), selected)
	if err != nil {
		return err
	}
	// Exclusive creation plus private DACL, actual file flush and closed-writer
	// selection precede activation. Missing/foreign existing control is never
	// replaced by a newly inferred certificate.
	root := t.nodes[0]
	node, err := t.add(ctx, root.root, PrivateRuntimePreparedPath, PrivateRuntimePreparedPath, raw, false, true)
	if err != nil {
		return err
	}
	if err := t.flushFile(ctx, node); err != nil {
		return err
	}
	if err := windowsRuntimeSealNode(ctx, node); err != nil {
		return err
	}
	current, err := windowsRuntimePreparedNode(node)
	if err != nil || node.durable == nil || *node.durable != current {
		return errors.Join(ErrChanged, err)
	}
	after, err := t.preparedNodes(ctx)
	if err != nil {
		return err
	}
	return decodeRuntimePrepared(raw, t.parent.id.String(), after)
}

func (t *windowsRuntimeTree) readPrepared(ctx context.Context) error {
	root := t.nodes[0]
	file, id, err := windowsRuntimeReadOnly(ctx, root.root, PrivateRuntimePreparedPath, false)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || info.Size() <= 0 || info.Size() > 16384 {
		return errors.Join(ErrChanged, err, file.Close())
	}
	raw := make([]byte, int(info.Size()))
	if _, err := io.ReadFull(file, raw); err != nil {
		return errors.Join(err, file.Close())
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return errors.Join(err, file.Close())
	}
	profile, err := windowsPrivateObjectState(syscall.Handle(file.Fd()), 1, user, 0x001f01ff)
	if err != nil {
		return errors.Join(err, file.Close())
	}
	t.nodes = append(t.nodes, &windowsRuntimeNode{parent: root.root, name: PrivateRuntimePreparedPath, relative: PrivateRuntimePreparedPath, file: file, id: id, content: raw, private: profile})
	return nil
}

func (t *windowsRuntimeTree) confirmPrepared(ctx context.Context, hooks *windowsRuntimeHooks) error {
	if len(t.nodes) == 9 {
		// Pre-certificate installations have no reusable barrier evidence. The
		// only migration is actual original-file flushes. A mapped executable
		// may deny them: return failure, preserve the home, and let the caller
		// repeat this same request from the verified bundle executable after
		// stopping the installed launcher. Inspection/hashes never mint proof.
		if err := t.flush(ctx, hooks, true); err != nil {
			return errors.Join(errors.New("runtime has no prepared durability record; repeat from the verified bundle executable after the installed launcher stops"), err)
		}
		if err := t.writePrepared(ctx); err != nil {
			return err
		}
		t.preparedCreated = true
	} else {
		if err := t.sealFiles(ctx); err != nil {
			return err
		}
		selected, err := t.preparedNodes(ctx)
		if err != nil {
			return err
		}
		if err := decodeRuntimePrepared(t.nodes[9].content, t.parent.id.String(), selected); err != nil {
			return err
		}
		for index, node := range t.nodes[:9] {
			if !node.directory {
				version := selected[index]
				node.durable = &version
			}
		}
		// The small control file has no image mapping. Confirm its own
		// bytes with a real flush and retain the same native version through
		// sealing; its own JSON never self-attests its current durability.
		control := t.nodes[9]
		if err := t.flushFile(ctx, control); err != nil {
			return err
		}
		if err := windowsRuntimeSealNode(ctx, control); err != nil {
			return err
		}
		if hooks != nil && hooks.beforeFlush != nil {
			if err := hooks.beforeFlush(true); err != nil {
				return err
			}
		}
	}
	// The record proves pre-activation files only. Every repeat still performs
	// real current subtree and original-parent namespace barriers.
	return t.flushDirectories(ctx)
}

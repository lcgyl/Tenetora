package safeio

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func (r *windowsPublishedRemoval) checkParentSecurity(ctx context.Context) error {
	if err := r.selected.check(ctx); err != nil {
		return err
	}
	if r.proof.ParentSecurity == "" {
		// Older proofs were issued only under the strict private-parent policy.
		// Do not use a newly observed ordinary DACL to upgrade those proofs.
		return privateDirectoryProfile(r.parent)
	}
	if r.selected.security != r.proof.ParentSecurity {
		return ErrChanged
	}
	return nil
}

func checkRemovalParentProfile(ctx context.Context, root *os.Root, expectedID string, proof RemovalProof) (returned error) {
	if proof.ParentID != expectedID {
		return ErrChanged
	}
	if proof.ParentSecurity == "" {
		return checkPrivateRemovalDirectory(root, proof.ParentID)
	}
	selected, err := selectWindowsCreationParent(ctx, root)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, selected.file.Close()) }()
	if selected.id.String() != proof.ParentID || selected.security != proof.ParentSecurity {
		return ErrChanged
	}
	return selected.check(ctx)
}

// A hard-linked file object has several names but one full-ID. A ReOpenFile
// on its anchor does not select its public/capture link. Open the intended
// leaf relative to the original retained parent, deny DELETE sharing for the
// mutation, and prove it is the still-retained original object before use.
// No path rename/disposition, new content, or same-byte replacement is used.
func windowsRemovalNamespaceHandle(ctx context.Context, parent *os.Root, name string, witness *os.File, id, sha string, limit int64) (*os.File, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return nil, err
	}
	actual, err := publicationHandleID(witness)
	if err != nil || actual != id {
		return nil, errors.Join(ErrChanged, err)
	}
	if err := applyPublicationMode(witness, 0600); err != nil {
		return nil, err
	}
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, err
	}
	defer selected.file.Close()
	file, err := windowsOpenLeaf(selected.file, name, 0x00010000|windowsReadControl|windowsReadAttributes|1, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ, nil)
	if err != nil {
		return nil, err
	}
	fail := func(cause error) (*os.File, error) { return nil, errors.Join(cause, file.Close()) }
	actual, err = publicationHandleID(file)
	if err != nil || actual != id {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := applyPublicationMode(file, 0600); err != nil {
		return fail(err)
	}
	if err := windowsCheckNamespaceHeldName(parent, name, file, id); err != nil {
		return fail(err)
	}
	info, err := file.Stat()
	if err != nil || info.Size() > limit || info.Size() < 0 {
		return fail(errors.Join(ErrChanged, err))
	}
	raw := make([]byte, info.Size())
	if n, err := file.ReadAt(raw, 0); err != nil || n != len(raw) {
		return fail(errors.Join(ErrChanged, err))
	}
	if contentDigest(raw) != sha {
		return fail(ErrChanged)
	}
	after, err := file.Stat()
	if err != nil || after.Size() != info.Size() {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	return file, nil
}

// Receipt readers keep the original link alive without a WRITE_DATA handle;
// the subsequent named namespace guard can therefore deny WRITE and DELETE.
func windowsRemovalReadFile(ctx context.Context, parent *os.Root, name string) (out *os.File, returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := mutationContext(ctx); err != nil {
		return nil, err
	}
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := selected.file.Close(); err != nil {
			returned = errors.Join(returned, err)
			if out != nil {
				returned = errors.Join(returned, out.Close())
				out = nil
			}
		}
	}()
	file, err := windowsOpenLeaf(selected.file, name, 0x00120089, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return nil, err
	}
	fail := func(cause error) (*os.File, error) { return nil, errors.Join(cause, file.Close()) }
	user, err := windowsCurrentUserSID()
	if err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	if _, err := publicationFileIDAt(parent, name, file); err != nil {
		return fail(err)
	}
	if err := selected.check(ctx); err != nil {
		return fail(err)
	}
	return file, nil
}

// Select only the private child under the retained ordinary parent. This is
// the read side of windowsCreatePrivateChild, not permission repair or a new
// receipt. The caller still compares the original persisted directory ID.
func (r *windowsPublishedRemoval) openQuarantine(ctx context.Context) (*os.File, windowsIdentity, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var zero windowsIdentity
	if err := r.selected.check(ctx); err != nil {
		return nil, zero, err
	}
	file, err := windowsOpenLeaf(r.selected.file, r.private, 0x00120089, windowsFileOpen, windowsDirectoryFile, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return nil, zero, err
	}
	fail := func(cause error) (*os.File, windowsIdentity, error) {
		return nil, zero, errors.Join(cause, file.Close())
	}
	id, err := windowsHandleIdentity(file, true)
	if err != nil {
		return fail(err)
	}
	user, err := windowsCurrentUserSID()
	if err != nil {
		return fail(err)
	}
	if err := windowsValidatePrivate(file, user); err != nil {
		return fail(err)
	}
	if _, err := publicationFileIDAt(r.parent, r.private, file); err != nil {
		return fail(err)
	}
	if err := r.selected.check(ctx); err != nil {
		return fail(err)
	}
	return file, id, nil
}

func windowsRemovalRename(ctx context.Context, source, destination *os.Root, oldname, newname string, original *fixedInput) (returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := original.check(ctx, source, oldname, 64*1024*1024); err != nil {
		return err
	}
	file, err := windowsRemovalNamespaceHandle(ctx, source, oldname, original.file, original.version.ID, original.version.SHA, 64*1024*1024)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	to, err := selectWindowsCreationParent(ctx, destination)
	if err != nil {
		return err
	}
	defer to.file.Close()
	text, err := windowsLeaf(newname)
	if err != nil {
		return err
	}
	if err := to.check(ctx); err != nil {
		return err
	}
	value := windowsNameInformation{RootDirectory: syscall.Handle(to.file.Fd()), FileNameLength: uint32((len(text) - 1) * 2)}
	copy(value.FileName[:], text)
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), 10)
	runtime.KeepAlive(file)
	runtime.KeepAlive(to)
	runtime.KeepAlive(value)
	if status != 0 || ios.Status != 0 {
		if int32(uint32(status)) < 0 {
			return windowsNTError(status)
		}
		if int32(uint32(ios.Status)) < 0 {
			return windowsNTError(ios.Status)
		}
		return errors.New("original-link rename did not complete synchronously")
	}
	return nil
}

func windowsRemovalDispose(ctx context.Context, parent *os.Root, name string, original *os.File, id, sha string, limit int64) (returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	file, err := windowsRemovalNamespaceHandle(ctx, parent, name, original, id, sha, limit)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	flags := uint32(1 | 2)
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 64)
	runtime.KeepAlive(file)
	if status != 0 || ios.Status != 0 {
		if int32(uint32(status)) < 0 {
			return windowsNTError(status)
		}
		if int32(uint32(ios.Status)) < 0 {
			return windowsNTError(ios.Status)
		}
		return errors.New("original-link disposition did not complete synchronously")
	}
	return nil
}

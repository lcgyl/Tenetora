//go:build windows

package safeio

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"reflect"
	"runtime"
	"syscall"
	"unsafe"
)

func (s *Store) windowsRetirementParents(ctx context.Context, name string) (result []WindowsRetirementParent, returned error) {
	for n := path.Dir(name); ; n = path.Dir(n) {
		if len(result) >= 16 {
			return nil, ErrChanged
		}
		root := s.root
		closeRoot := func() error { return nil }
		if n != "." {
			var err error
			root, err = s.OpenDirectory(n)
			if err != nil {
				return nil, err
			}
			closeRoot = root.Close
		}
		file, id, err := windowsPinnedDirectory(root)
		if err != nil {
			return nil, errors.Join(err, closeRoot())
		}
		security, err := windowsSecuritySnapshot(file)
		if err := errors.Join(err, file.Close(), closeRoot()); err != nil {
			return nil, err
		}
		result = append(result, WindowsRetirementParent{n, id.String(), security})
		if n == "." {
			break
		}
	}
	return result, ctx.Err()
}
func (s *Store) CheckWindowsRetirementParents(ctx context.Context, name string, expected []WindowsRetirementParent) error {
	return s.checkWindowsRetirementParents(ctx, name, expected)
}

// ConfirmWindowsRetirementParentsDurable uses the original ordinary parent's
// exact native identity and descriptor. It never claims the parent is private
// data or owns its other entries.
func (s *Store) ConfirmWindowsRetirementParentsDurable(ctx context.Context, name string, expected []WindowsRetirementParent) (returned error) {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, name, expected); err != nil {
		return err
	}
	parent, _, err := s.parent(name, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	if err := syncDirectory(parent); err != nil {
		return err
	}
	return s.checkWindowsRetirementParents(ctx, name, expected)
}
func (s *Store) checkWindowsRetirementParents(ctx context.Context, name string, expected []WindowsRetirementParent) error {
	actual, err := s.windowsRetirementParents(ctx, name)
	if err != nil || !reflect.DeepEqual(actual, expected) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}
func windowsRetirementFileState(file *os.File, p WindowsRetirementFile) (WindowsRetirementFile, error) {
	v, err := windowsPublicationVersion(file)
	if err != nil {
		return p, err
	}
	security, err := windowsSecuritySnapshot(file)
	if err != nil {
		return p, err
	}
	n, sha, err := hashRetainedInput(file, 64*1024*1024)
	if err != nil {
		return p, err
	}
	p.ID, p.Size, p.SHA256, p.Security = v.id, n, sha, security
	p.Creation, p.Write, p.Change, p.Attributes, p.Links = v.creation, v.write, v.change, v.attributes, v.links
	after, err := windowsPublicationVersion(file)
	if err != nil || after != v {
		return p, errors.Join(ErrChanged, err)
	}
	securityAfter, err := windowsSecuritySnapshot(file)
	if err != nil || securityAfter != security {
		return p, errors.Join(ErrChanged, err)
	}
	return p, nil
}

func (s *Store) SelectWindowsRetirementFile(ctx context.Context, name string, selected *InputVersion) (p WindowsRetirementFile, returned error) {
	if selected == nil || selected.state == nil {
		return p, ErrChanged
	}
	if err := selected.Check(ctx, s, name); err != nil {
		return p, err
	}
	pin, err := selected.pin(s, name, selected.state.limit)
	if err != nil {
		return p, err
	}
	defer func() { returned = errors.Join(returned, pin.release()) }()
	p.Path = name
	p.Parents, err = s.windowsRetirementParents(ctx, name)
	if err != nil {
		return p, err
	}
	p, err = windowsRetirementFileState(pin.state.input.file, p)
	if err != nil {
		return p, err
	}
	p.OriginalChange, p.OriginalLinks = p.Change, p.Links
	return p, selected.Check(ctx, s, name)
}
func (s *Store) CheckWindowsRetirementFile(ctx context.Context, p WindowsRetirementFile, name string, selected *InputVersion) error {
	if path.Dir(name) != path.Dir(p.Path) {
		return ErrChanged
	}
	actual, err := s.SelectWindowsRetirementFile(ctx, name, selected)
	if err != nil {
		return err
	}
	actual.Path = p.Path
	actual.OriginalChange, actual.OriginalLinks, actual.NativeStep = p.OriginalChange, p.OriginalLinks, p.NativeStep
	if !reflect.DeepEqual(actual, p) {
		return fmt.Errorf("%w: original retirement version differs", ErrChanged)
	}
	return nil
}

// CheckWindowsRetirementDelete proves that the exact original file can be
// opened with the delete access and share contract required by retirement.
// It performs no disposition or permission change. Callers use it for a
// whole-operation preflight so a later occupied file cannot leave earlier
// runtime entries already removed.
func (s *Store) CheckWindowsRetirementDelete(ctx context.Context, p WindowsRetirementFile, name string) (returned error) {
	if path.Dir(name) != path.Dir(p.Path) || len(p.Parents) == 0 {
		return ErrChanged
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	parent, leaf, err := s.parent(name, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	pinned, parentID, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, pinned.Close()) }()
	if parentID.String() != p.Parents[0].ID {
		return ErrChanged
	}
	file, err := windowsOpenLeaf(pinned, leaf, 1|windowsLinkDeleteAccess|windowsReadAttributes|windowsReadControl,
		windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	actual, err := windowsRetirementFileState(file, p)
	if err != nil || !reflect.DeepEqual(actual, p) {
		return errors.Join(ErrChanged, err)
	}
	if err := windowsCheckNativeName(pinned, leaf, p.ID); err != nil {
		return err
	}
	return s.checkWindowsRetirementParents(ctx, p.Path, p.Parents)
}

// CheckWindowsRetirementRetry permits an ordinary retry only when every
// original name still identifies the unchanged original object. An absent
// name does not prove an earlier disposition: link count and surviving bytes
// cannot distinguish it from an independent write or removal.
func (s *Store) CheckWindowsRetirementRetry(ctx context.Context, p WindowsRetirementFile, names []string) (returned error) {
	if p.NativeStep >= 32 || len(names) == 0 || int(p.Links) != len(names) {
		return ErrChanged
	}
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || path.Dir(name) != path.Dir(p.Path) {
			return ErrChanged
		}
		seen[name] = true
	}
	if !seen[p.Path] {
		return ErrChanged
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	parent, _, err := s.parent(p.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	pinned, parentID, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, pinned.Close()) }()
	if len(p.Parents) == 0 || parentID.String() != p.Parents[0].ID {
		return ErrChanged
	}
	for _, name := range names {
		file, openErr := windowsOpenLeaf(pinned, path.Base(name), 1|windowsReadAttributes|windowsReadControl,
			windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil)
		if openErr != nil {
			return errors.Join(ErrChanged, openErr)
		}
		actual, stateErr := windowsRetirementFileState(file, p)
		nameErr := windowsCheckNativeName(pinned, path.Base(name), p.ID)
		closeErr := file.Close()
		if stateErr != nil || nameErr != nil || closeErr != nil || !reflect.DeepEqual(actual, p) {
			return errors.Join(ErrChanged, stateErr, nameErr, closeErr)
		}
	}
	return s.checkWindowsRetirementParents(ctx, p.Path, p.Parents)
}

// DiscardWindowsRetirementFile removes one exact native file name. Every
// remaining hard-link name must come from the original durable uninstall
// record. The byte guard uses a surviving name until the removed name's own
// handles close and its final native state is recorded.
func (s *Store) DiscardWindowsRetirementFile(ctx context.Context, p WindowsRetirementFile, names []string, advance func(WindowsRetirementFile) error) (returned error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	applied := false
	defer func() {
		if applied {
			returned = markWindowsNamespaceApplied(returned)
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if advance == nil || p.NativeStep >= 32 || len(names) == 0 || int(p.Links) != len(names) {
		return ErrChanged
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	parent, leaf, err := s.parent(p.Path, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	pinned, parentID, err := windowsPinnedDirectory(parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, pinned.Close()) }()
	if len(p.Parents) == 0 || parentID.String() != p.Parents[0].ID {
		return ErrChanged
	}
	survivor := ""
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || path.Dir(name) != path.Dir(p.Path) {
			return ErrChanged
		}
		seen[name] = true
		if name != p.Path {
			survivor = path.Base(name)
		}
	}
	if !seen[p.Path] {
		return ErrChanged
	}
	if survivor == "" {
		survivor = leaf
	}
	// Include READ_DATA so the share contract actually excludes data writers.
	guard, err := windowsOpenLeaf(pinned, survivor, 1|windowsReadAttributes|windowsReadControl, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_DELETE, nil)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, guard.Close()) }()
	current, err := windowsRetirementFileState(guard, p)
	if err != nil {
		return errors.Join(ErrChanged, err, errors.New("retirement survivor facts changed"))
	}
	if !reflect.DeepEqual(current, p) {
		return errors.Join(ErrChanged, err, errors.New("retirement survivor facts changed"))
	}
	for _, name := range names {
		if err := windowsCheckNativeName(pinned, path.Base(name), p.ID); err != nil {
			return fmt.Errorf("retirement survivor name %s: %w", name, err)
		}
	}
	file, err := windowsOpenLeaf(pinned, leaf, windowsLinkDeleteAccess|windowsReadAttributes|windowsReadControl, windowsFileOpen, windowsNonDirectory, syscall.FILE_SHARE_READ, nil)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			returned = errors.Join(returned, file.Close())
		}
	}()
	id, err := publicationHandleID(file)
	if err != nil || id != p.ID {
		return errors.Join(ErrChanged, err)
	}
	// This narrow seam is available only to same-package tests.
	if err := s.windowsLinkStep(ctx, "before-file-retirement-disposition", parent, leaf); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return fmt.Errorf("retirement parent changed before disposition: %w", err)
	}
	current, err = windowsRetirementFileState(guard, p)
	if err != nil || !reflect.DeepEqual(current, p) {
		return errors.Join(ErrChanged, err, errors.New("retirement delete guard facts changed"))
	}
	if err := windowsCheckNativeName(pinned, leaf, p.ID); err != nil {
		return fmt.Errorf("retirement target name changed: %w", err)
	}
	proc, err := windowsProc("ntdll.dll", "NtSetInformationFile")
	if err != nil {
		return err
	}
	flags := uint32(1 | 2)
	var ios windowsIOStatus
	status, _, _ := proc.Call(file.Fd(), uintptr(unsafe.Pointer(&ios)), uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), 64)
	runtime.KeepAlive(file)
	if int32(uint32(status)) < 0 {
		return windowsNTError(status)
	}
	if status != 0 || ios.Status != 0 {
		return ErrChanged
	}
	applied = true
	err = file.Close()
	closed = true
	if err != nil {
		return err
	}
	if _, err := parent.Lstat(leaf); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	for _, name := range names {
		if name != p.Path {
			if err := windowsCheckNativeName(pinned, path.Base(name), p.ID); err != nil {
				return err
			}
		}
	}
	next, err := windowsRetirementFileState(guard, p)
	if err != nil {
		return err
	}
	if next.Links+1 != p.Links {
		return ErrChanged
	}
	expected := p
	expected.Change, expected.Links = next.Change, next.Links
	if !reflect.DeepEqual(expected, next) {
		return ErrChanged
	}
	next.NativeStep++
	if err := s.checkWindowsRetirementParents(ctx, p.Path, p.Parents); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if err := advance(next); err != nil {
		return err
	}
	after, err := windowsRetirementFileState(guard, next)
	if err != nil || !reflect.DeepEqual(after, next) {
		return errors.Join(ErrChanged, err)
	}
	if _, err := parent.Lstat(leaf); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	for _, name := range names {
		if name != p.Path {
			if err := windowsCheckNativeName(pinned, path.Base(name), p.ID); err != nil {
				return err
			}
		}
	}
	return s.checkWindowsRetirementParents(ctx, p.Path, p.Parents)
}

//go:build windows

package safeio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

type WindowsImageSource struct{ state *windowsImageSourceState }

type windowsImageSourceState struct {
	mu       sync.Mutex
	module   uintptr
	file     *os.File
	parent   *os.Root
	leaf     string
	facts    WindowsImageSourceFacts
	raw      []byte
	closed   bool
	closeErr error
}

// CurrentWindowsImageID returns the native identity of the image executing
// this process. It distinguishes self-uninstall handoff from an independent
// controller holding another copy of the same executable bytes.
func CurrentWindowsImageID(ctx context.Context) (string, error) {
	source, err := AcquireWindowsImageSource(ctx, 128*1024*1024)
	if err != nil {
		return "", err
	}
	_, facts, snapshotErr := source.Snapshot(ctx)
	return facts.ID, errors.Join(snapshotErr, source.Close())
}

func AcquireWindowsImageSource(ctx context.Context, limit int64) (selected *WindowsImageSource, returned error) {
	if limit <= 0 || limit > 128*1024*1024 {
		return nil, ErrChanged
	}
	module, err := windowsMainImage()
	if err != nil {
		return nil, err
	}
	name, err := windowsMainImageName(module)
	if err != nil {
		return nil, err
	}
	wide, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(wide, syscall.GENERIC_READ|windowsReadControl, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open mapped main-image file: %w", err)
	}
	file := os.NewFile(uintptr(h), "original running image")
	if file == nil {
		return nil, errors.Join(os.ErrInvalid, syscall.CloseHandle(h))
	}
	s := &windowsImageSourceState{module: module, file: file, leaf: filepath.Base(name)}
	defer func() {
		if selected == nil {
			returned = errors.Join(returned, s.close())
		}
	}()
	v, err := windowsPublicationVersion(file)
	if err != nil || v.size <= 0 || v.size > limit {
		return nil, errors.Join(ErrChanged, err)
	}
	security, err := windowsSecuritySnapshot(file)
	if err != nil {
		return nil, err
	}
	if err := windowsCheckMainImageFile(ctx, module, file); err != nil {
		return nil, err
	}
	s.parent, err = os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, fmt.Errorf("open mapped main-image parent: %w", err)
	}
	parent, parentID, err := windowsPinnedDirectory(s.parent)
	if err != nil {
		return nil, err
	}
	parentSecurity, err := windowsSecuritySnapshot(parent)
	err = errors.Join(err, parent.Close())
	if err != nil {
		return nil, err
	}
	s.raw, err = io.ReadAll(io.LimitReader(file, v.size+1))
	if err != nil || int64(len(s.raw)) != v.size {
		return nil, errors.Join(ErrChanged, err)
	}
	s.facts = WindowsImageSourceFacts{ID: v.id, SHA256: contentDigest(s.raw), Security: security, ParentID: parentID.String(), ParentSecurity: parentSecurity, Creation: v.creation, Write: v.write, Change: v.change, Size: v.size, Attributes: v.attributes, Links: v.links}
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	return &WindowsImageSource{state: s}, nil
}

func (s *windowsImageSourceState) check(ctx context.Context) (returned error) {
	if s == nil || s.closed || s.file == nil || s.parent == nil {
		return ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	v, err := windowsPublicationVersion(s.file)
	if err != nil {
		return err
	}
	p := s.facts
	if v.id != p.ID || v.creation != p.Creation || v.write != p.Write || v.change != p.Change || v.size != p.Size || v.attributes != p.Attributes || v.links != p.Links {
		return ErrChanged
	}
	security, err := windowsSecuritySnapshot(s.file)
	if err != nil || security != p.Security {
		return errors.Join(ErrChanged, err)
	}
	parent, parentID, err := windowsPinnedDirectory(s.parent)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	parentSecurity, err := windowsSecuritySnapshot(parent)
	if err != nil || parentID.String() != p.ParentID || parentSecurity != p.ParentSecurity {
		return errors.Join(ErrChanged, err)
	}
	if err := windowsCheckNativeName(parent, s.leaf, p.ID); err != nil {
		return err
	}
	if err := windowsCheckMainImageFile(ctx, s.module, s.file); err != nil {
		return err
	}
	n, sha, err := hashRetainedInput(s.file, p.Size)
	if err != nil || n != p.Size || sha != p.SHA256 {
		return errors.Join(ErrChanged, err)
	}
	after, err := windowsPublicationVersion(s.file)
	if err != nil || after != v {
		return errors.Join(ErrChanged, err)
	}
	security, err = windowsSecuritySnapshot(s.file)
	if err != nil || security != p.Security {
		return errors.Join(ErrChanged, err)
	}
	return windowsCheckMainImageFile(ctx, s.module, s.file)
}

func (s *WindowsImageSource) Snapshot(ctx context.Context) (raw []byte, facts WindowsImageSourceFacts, err error) {
	if s == nil || s.state == nil {
		return nil, facts, ErrChanged
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if err := state.check(ctx); err != nil {
		return nil, facts, err
	}
	return bytes.Clone(state.raw), state.facts, nil
}
func (s *WindowsImageSource) Check(ctx context.Context) error {
	if s == nil || s.state == nil {
		return ErrChanged
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.check(ctx)
}
func (s *WindowsImageSource) Close() error {
	if s == nil || s.state == nil {
		return nil
	}
	return s.state.close()
}
func (s *windowsImageSourceState) close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	if s.file != nil {
		s.closeErr = errors.Join(s.closeErr, s.file.Close())
	}
	if s.parent != nil {
		s.closeErr = errors.Join(s.closeErr, s.parent.Close())
	}
	s.raw = nil
	return s.closeErr
}

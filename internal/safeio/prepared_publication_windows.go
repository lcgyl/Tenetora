package safeio

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sync"
)

const windowsPreparedPublicationFormat = "tenetora-windows-prepared-publication-v1"

type WindowsPreparedPublication struct {
	Format              string                `json:"format"`
	Home                string                `json:"home"`
	OwnerParentID       string                `json:"owner_parent_id"`
	OwnerParentSecurity string                `json:"owner_parent_security"`
	File                WindowsStoreFinalFile `json:"file"`
}

type WindowsPreparedAuthority struct {
	Controller *WindowsReleaseStoreController
	Previous   *WindowsReleaseStorePrevious
	Before     WindowsStoreBeforePublication
	Issue      func(context.Context, *WindowsPreparedProof) error
	Verify     func(context.Context, WindowsPreparedPublication) error
}
type windowsPreparedAuthorityKey struct{}

type WindowsPreparedError struct {
	Created      bool
	MaybeCreated bool
	Issued       bool
	Cause        error
}

func (e *WindowsPreparedError) Error() string               { return "V2 prepared confirmation: " + e.Cause.Error() }
func (e *WindowsPreparedError) Unwrap() error               { return e.Cause }
func (e *WindowsPreparedError) TargetWritesUncertain() bool { return e.MaybeCreated }

func WithWindowsPreparedAuthority(ctx context.Context, a WindowsPreparedAuthority) (context.Context, error) {
	if a.Verify == nil || ctx.Value(windowsPreparedAuthorityKey{}) != nil {
		return ctx, ErrChanged
	}
	if a.Issue != nil && (a.Controller == nil || a.Previous == nil || a.Controller.before != a.Previous || a.Previous.session == nil || a.Controller.store != a.Previous.session.store) {
		return ctx, ErrChanged
	}
	return context.WithValue(ctx, windowsPreparedAuthorityKey{}, a), nil
}

func (s *Store) observePreparedSlot(ctx context.Context) (slot WindowsStoreBeforeFile, returned error) {
	root, id, err := windowsPinnedDirectory(s.root)
	if err != nil {
		return slot, err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	security, err := windowsSecuritySnapshot(root)
	if err != nil {
		return slot, err
	}
	slot.Value = WindowsStoreFinalFile{Path: PrivateRuntimePreparedPath, ParentID: id.String(), ParentSecurity: security}
	file, err := windowsStoreRead(ctx, s.root, PrivateRuntimePreparedPath, 16384)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrChanged) {
		return slot, ctx.Err()
	}
	if err != nil {
		return slot, err
	}
	defer func() { returned = errors.Join(returned, file.close()) }()
	session := &windowsStoreSession{store: s}
	slot.Value, err = session.finalFile(ctx, file, windowsStoreSlot{Path: PrivateRuntimePreparedPath, ParentID: id.String(), After: file.version()}, false)
	if err != nil {
		return slot, err
	}
	slot.Present = true
	return slot, ctx.Err()
}

func preparedOwnerParent(parent *Store) (id, security string, returned error) {
	file, native, err := windowsPinnedDirectory(parent.root)
	if err != nil {
		return "", "", err
	}
	defer func() { returned = errors.Join(returned, file.Close()) }()
	security, err = windowsSecuritySnapshot(file)
	return native.String(), security, err
}

func validWindowsPreparedPublication(p WindowsPreparedPublication) bool {
	f := p.File
	return p.Format == windowsPreparedPublicationFormat && windowsStoreDigest.MatchString(p.Home) && privateRuntimeNativeID.MatchString(p.OwnerParentID) && windowsStoreDigest.MatchString(p.OwnerParentSecurity) && f.Path == PrivateRuntimePreparedPath && privateRuntimeNativeID.MatchString(f.ParentID) && windowsStoreDigest.MatchString(f.ParentSecurity) && privateRuntimeNativeID.MatchString(f.File.ID) && windowsStoreDigest.MatchString(f.SHA256) && windowsStoreDigest.MatchString(f.Security) && f.File.Size > 0 && f.File.Size <= 16384 && f.File.CreationTime > 0 && f.File.WriteTime > 0 && f.File.ChangeTime > 0 && f.File.Links == 1 && f.File.Attributes&(0x10|0x400) == 0
}

// The caller must obtain p from its original PUBLIC owner event. This method
// reads only that single object and creates no issuance or durability proof.
func (s *Store) CheckWindowsPreparedPublication(ctx context.Context, p WindowsPreparedPublication) (returned error) {
	if !validWindowsPreparedPublication(p) || p.Home != s.Fingerprint() {
		return ErrChanged
	}
	parent, err := OpenInput(filepath.Dir(s.Path()))
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	check := func() error {
		if _, err := parent.NamespaceFacts(ctx); err != nil {
			return err
		}
		id, security, err := preparedOwnerParent(parent)
		if err != nil || id != p.OwnerParentID || security != p.OwnerParentSecurity {
			return errors.Join(ErrChanged, err)
		}
		if err := windowsStoreNamedID(parent.root, filepath.Base(s.Path()), p.File.ParentID); err != nil {
			return err
		}
		actual, err := s.observePreparedSlot(ctx)
		if err != nil || !actual.Present || actual.Value != p.File {
			return errors.Join(ErrChanged, err)
		}
		if err := windowsStoreNamedID(parent.root, filepath.Base(s.Path()), p.File.ParentID); err != nil {
			return err
		}
		_, err = parent.NamespaceFacts(ctx)
		return errors.Join(ctx.Err(), err)
	}
	if err := check(); err != nil {
		return err
	}
	return check()
}

func (s *Store) CheckWindowsPreparedBefore(ctx context.Context, original WindowsStoreBeforeFile, issued *WindowsPreparedPublication) error {
	if original.Value.Path != PrivateRuntimePreparedPath {
		return ErrChanged
	}
	want := original
	if issued != nil {
		if original.Present || !validWindowsPreparedPublication(*issued) || issued.Home != s.Fingerprint() || issued.File.ParentID != original.Value.ParentID || issued.File.ParentSecurity != original.Value.ParentSecurity {
			return ErrChanged
		}
		if err := s.CheckWindowsPreparedPublication(ctx, *issued); err != nil {
			return err
		}
		want = WindowsStoreBeforeFile{Present: true, Value: issued.File}
	}
	actual, err := s.observePreparedSlot(ctx)
	if err != nil || actual != want {
		return errors.Join(ErrChanged, err)
	}
	return ctx.Err()
}

type WindowsPreparedProof struct {
	mu          sync.Mutex
	active      bool
	issued      context.Context
	cancel      context.CancelFunc
	parent      *Store
	controller  *WindowsReleaseStoreController
	previous    *WindowsReleaseStorePrevious
	before      WindowsStoreBeforePublication
	tree        *windowsRuntimeTree
	node        *windowsRuntimeNode
	publication WindowsPreparedPublication
}

func (p *WindowsPreparedProof) snapshot(ctx context.Context) (out WindowsPreparedPublication, returned error) {
	c, t, node := p.controller, p.tree, p.node
	if c == nil || c.closed || c.session == nil || c.lock == nil || p.parent == nil || t == nil || node == nil || p.previous == nil || p.previous != c.before || p.previous.session == nil || p.previous.session.store != c.store || !t.preparedCreated || len(t.nodes) != 10 || node != t.nodes[9] || node.directory || node.relative != PrivateRuntimePreparedPath || node.durable == nil || p.before.Prepared.Present || t.nodes[0].id.String() != c.session.rootID {
		return out, ErrChanged
	}
	if err := c.checkBeforePublicationBase(ctx, p.before); err != nil {
		return out, err
	}
	if err := t.check(ctx); err != nil {
		return out, err
	}
	state, err := windowsRuntimePreparedNode(node)
	if err != nil || state != *node.durable {
		return out, errors.Join(ErrChanged, err)
	}
	selected, err := t.preparedNodes(ctx)
	if err != nil {
		return out, err
	}
	if err := decodeRuntimePrepared(node.content, t.parent.id.String(), selected); err != nil {
		return out, err
	}
	file := &windowsStoreFile{parent: c.store.root, name: PrivateRuntimePreparedPath, file: node.file, id: node.id, raw: node.content}
	value, err := c.session.finalFile(ctx, file, windowsStoreSlot{Path: PrivateRuntimePreparedPath, ParentID: c.session.rootID, After: file.version()}, false)
	if err != nil {
		return out, err
	}
	id, security, err := preparedOwnerParent(p.parent)
	if err != nil || id != t.parent.id.String() {
		return out, errors.Join(ErrChanged, err)
	}
	out = WindowsPreparedPublication{windowsPreparedPublicationFormat, c.store.Fingerprint(), id, security, value}
	if out.File.ParentID != p.before.Prepared.Value.ParentID || out.File.ParentSecurity != p.before.Prepared.Value.ParentSecurity {
		return out, ErrChanged
	}
	after, err := windowsRuntimePreparedNode(node)
	if err != nil || after != state {
		return out, errors.Join(ErrChanged, err)
	}
	return out, errors.Join(c.lock.Check(ctx), t.check(ctx))
}

func (p *WindowsPreparedProof) Publication(ctx context.Context) (WindowsPreparedPublication, error) {
	if p == nil {
		return WindowsPreparedPublication{}, ErrChanged
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.active || p.issued == nil {
		return WindowsPreparedPublication{}, ErrChanged
	}
	if err := errors.Join(ctx.Err(), p.issued.Err()); err != nil {
		return WindowsPreparedPublication{}, err
	}
	actual, err := p.snapshot(ctx)
	if err != nil || actual != p.publication {
		return WindowsPreparedPublication{}, errors.Join(ErrChanged, err)
	}
	return actual, p.issued.Err()
}
func (p *WindowsPreparedProof) Check(ctx context.Context) error {
	_, err := p.Publication(ctx)
	return err
}
func (p *WindowsPreparedProof) revoke() { p.cancel(); p.mu.Lock(); p.active = false; p.mu.Unlock() }

func newWindowsPreparedProof(ctx context.Context, parent *Store, a WindowsPreparedAuthority, tree *windowsRuntimeTree) (*WindowsPreparedProof, error) {
	issued, cancel := context.WithCancel(ctx)
	p := &WindowsPreparedProof{active: true, issued: issued, cancel: cancel, parent: parent, controller: a.Controller, previous: a.Previous, before: a.Before, tree: tree}
	if len(tree.nodes) != 10 {
		p.revoke()
		return nil, ErrChanged
	}
	p.node = tree.nodes[9]
	value, err := p.snapshot(ctx)
	if err != nil {
		p.revoke()
		return nil, err
	}
	p.publication = value
	if err := p.Check(ctx); err != nil {
		p.revoke()
		return nil, err
	}
	return p, nil
}

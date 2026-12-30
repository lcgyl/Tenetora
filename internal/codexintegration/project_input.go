package codexintegration

import (
	"context"
	"errors"
	"io/fs"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// ProjectDocumentInput distinguishes an absent .codex directory from a missing
// file inside an existing directory. It is an observation, never ownership or
// permission to create a directory. Unsafe/changed parents are not absence.
type ProjectDocumentInput struct {
	Raw      []byte
	Version  *safeio.InputVersion
	State    string
	ParentID string
	Leaf     string
	store    *safeio.Store
	parent   *safeio.MetadataVersion
	root     *safeio.MetadataVersion
}

func (p *ProjectDocumentInput) Close() {
	if p == nil {
		return
	}
	if p.root != nil {
		_ = p.root.Close()
	}
	if p.Version != nil {
		_ = p.Version.Close()
	}
	if p.parent != nil {
		_ = p.parent.Close()
	}
}
func SelectProjectDocument(ctx context.Context, store *safeio.Store, leaf string, limit int64) (selected *ProjectDocumentInput, returned error) {
	if leaf != "hooks.json" && leaf != "config.toml" {
		return nil, ErrConfig
	}
	p := &ProjectDocumentInput{store: store, Leaf: leaf}
	defer func() {
		if returned != nil {
			p.Close()
		}
	}()
	root, err := store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	p.root = root
	if err := p.root.CheckDirectory(ctx, store, "."); err != nil {
		return nil, err
	}
	parent, err := store.SelectMetadata(ctx, ".codex", safeio.MetadataObserve)
	if errors.Is(err, fs.ErrNotExist) {
		if _, again := store.EntryKind(".codex"); !errors.Is(again, fs.ErrNotExist) {
			return nil, safeio.ErrChanged
		}
		if err := p.root.CheckDirectory(ctx, store, "."); err != nil {
			return nil, err
		}
		p.State = "parent-absent"
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.parent = parent
	facts, err := parent.Facts()
	if err != nil || facts.Kind != "directory" {
		return nil, safeio.ErrChanged
	}
	p.ParentID = facts.NativeID
	raw, version, err := store.SelectInput(ctx, ".codex/"+leaf, limit, safeio.InputAuthored)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	p.Raw, p.Version = raw, version
	p.State = "present"
	if version == nil {
		p.State = "file-absent"
	}
	if err := p.Check(ctx); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *ProjectDocumentInput) Check(ctx context.Context) error {
	if p == nil || p.store == nil {
		return safeio.ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.root == nil {
		return safeio.ErrChanged
	}
	if err := p.root.CheckDirectory(ctx, p.store, "."); err != nil {
		return err
	}
	if p.State == "parent-absent" {
		if _, err := p.store.EntryKind(".codex"); !errors.Is(err, fs.ErrNotExist) {
			return safeio.ErrChanged
		}
		return nil
	}
	if p.parent == nil {
		return safeio.ErrChanged
	}
	if err := p.parent.CheckDirectory(ctx, p.store, ".codex"); err != nil {
		return err
	}
	if p.Version != nil {
		return p.Version.Check(ctx, p.store, ".codex/"+p.Leaf)
	}
	if _, err := p.store.EntryKind(".codex/" + p.Leaf); !errors.Is(err, fs.ErrNotExist) {
		return safeio.ErrChanged
	}
	return nil
}

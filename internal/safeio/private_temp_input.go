package safeio

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
)

// CopyInput creates a private SDK principal file only inside this fresh work
// namespace. It has no publication anchors and never replaces an existing file.
// The creation ID stays pinned across closing the writer and selecting the
// final read version, including Windows' real private DACL contract.
func (t *PrivateTemp) CopyInput(ctx context.Context, relative string, raw []byte, limit int64) (result *InputVersion, returned error) {
	if t == nil {
		return nil, ErrChanged
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	defer func() {
		if returned != nil && result != nil {
			returned = errors.Join(returned, result.Close())
			result = nil
		}
	}()
	if limit <= 0 || limit > 64*1024*1024 || int64(len(raw)) > limit {
		return nil, errors.New("private SDK input exceeds its bound")
	}
	if _, err := components(relative); err != nil {
		return nil, err
	}
	if err := t.checkLocked(ctx); err != nil {
		return nil, err
	}
	store := t.Store()
	if store == nil {
		return nil, ErrChanged
	}
	parentName := path.Dir(relative)
	if parentName != "." {
		if err := store.EnsureDirectory(ctx, parentName); err != nil {
			return nil, err
		}
	}
	parentVersion, err := store.SelectMetadata(ctx, parentName, MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, parentVersion.Close()) }()
	if err := parentVersion.CheckDirectory(ctx, store, parentName); err != nil {
		return nil, err
	}
	parent, name, err := store.parent(relative, false)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	writer, err := createPrivateFile(ctx, parent, name, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	writerOpen := true
	defer func() {
		if writerOpen {
			returned = errors.Join(returned, writer.Close())
		}
	}()
	createdID, err := publicationHandleID(writer)
	if err != nil {
		return nil, err
	}
	n, err := writer.Write(raw)
	if err != nil || n != len(raw) {
		return nil, errors.Join(io.ErrShortWrite, err)
	}
	if err := writer.Sync(); err != nil {
		return nil, err
	}
	// This is only an original-object pin: its cached file times may change on
	// Windows when the last writer closes. Never promote those cached facts to
	// a later version; the final InputVersion is selected after writer closure.
	pin, err := store.SelectMetadata(ctx, relative, MetadataObserve)
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, pin.Close()) }()
	facts, err := pin.Facts()
	if err != nil || facts.Kind != "file" || facts.NativeID != createdID {
		return nil, errors.Join(ErrChanged, err)
	}
	closeErr := writer.Close()
	writerOpen = false
	if closeErr != nil {
		return nil, closeErr
	}
	if err := parentVersion.CheckDirectory(ctx, store, parentName); err != nil {
		return nil, err
	}
	input, err := store.SelectInputDigest(ctx, relative, limit, InputPrivateState)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*InputVersion, error) { return nil, errors.Join(err, input.Close()) }
	final, err := input.Facts()
	if err != nil || final.NativeID != createdID || final.Size != int64(len(raw)) || final.SHA256 != contentDigest(raw) {
		return fail(errors.Join(ErrChanged, err))
	}
	if err := input.Check(ctx, store, relative); err != nil {
		return fail(err)
	}
	if err := parentVersion.CheckDirectory(ctx, store, parentName); err != nil {
		return fail(err)
	}
	if err := t.checkLocked(ctx); err != nil {
		return fail(err)
	}
	if err := store.recordSceneInput(ctx, relative, input.state.input.file, createdID, contentDigest(raw)); err != nil {
		return fail(err)
	}
	return input, nil
}

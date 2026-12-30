package safeio

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
)

// directoryPathSelection retains every original directory from the Store root
// through the selected parent. It is an operation-local resource owner, not a
// serialized locator or a new ownership policy for ordinary directories.
type directoryPathSelection struct {
	mu       sync.Mutex
	store    *Store
	path     string
	nodes    []selectedPathDirectory
	closed   bool
	closeErr error
}

func (*directoryPathSelection) String() string   { return "directory path (sealed)" }
func (*directoryPathSelection) GoString() string { return "directory path (sealed)" }

type selectedPathDirectory struct {
	relative string
	root     *os.Root
	version  directoryVersion
	release  func() error // Bound to this original root.Close by the constructor.
}

func (s *Store) selectDirectoryPath(path string, parent *os.Root) (selected *directoryPathSelection, returned error) {
	parts, err := components(path)
	if err != nil {
		return nil, err
	}
	selected = &directoryPathSelection{store: s, path: path}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, selected.Close())
			selected = nil
		}
	}()
	for i := 0; i < len(parts); i++ {
		relative := strings.Join(parts[:i], "/")
		var root *os.Root
		if relative == "" {
			root, err = s.root.OpenRoot(".")
		} else {
			root, _, err = s.parent(relative+"/directory-selection-placeholder", false)
		}
		if err != nil {
			return selected, err
		}
		version, e := selectDirectoryVersion(root)
		if e != nil {
			return selected, errors.Join(e, root.Close())
		}
		selected.nodes = append(selected.nodes, selectedPathDirectory{relative: relative, root: root, version: version, release: root.Close})
	}
	// The path traversal must still refer to the caller's original parent.
	if err := selected.nodes[len(selected.nodes)-1].version.check(parent); err != nil {
		return selected, err
	}
	return selected, nil
}

// The context carries only this live, in-process original selection. A writer
// borrows it through cleanup; closing its sole owner revokes every such borrow.
type directoryPathContextKey struct{}

func (s *Store) selectDirectoryPathForOperation(ctx context.Context, path string, parent *os.Root) (*directoryPathSelection, func() error, error) {
	if selected, ok := ctx.Value(directoryPathContextKey{}).(*directoryPathSelection); ok && selected != nil && selected.path == path {
		selected.mu.Lock()
		defer selected.mu.Unlock()
		if selected.store != s || len(selected.nodes) == 0 {
			return nil, nil, ErrChanged
		}
		if err := selected.checkLocked(ctx, false); err != nil {
			return nil, nil, err
		}
		if err := selected.nodes[len(selected.nodes)-1].version.check(parent); err != nil {
			return nil, nil, err
		}
		return selected, func() error { return nil }, nil
	}
	selected, err := s.selectDirectoryPath(path, parent)
	if err != nil {
		return nil, nil, err
	}
	return selected, selected.Close, nil
}

func (p *directoryPathSelection) Check(ctx context.Context, named bool) error {
	if p == nil {
		return ErrChanged
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checkLocked(ctx, named)
}

func (p *directoryPathSelection) checkLocked(ctx context.Context, named bool) error {
	if p.store == nil || len(p.nodes) == 0 {
		return ErrChanged
	}
	// Check the original Store's own root lifetime without taking a second
	// inputLifetime read lock behind a concurrent Store.Close writer.
	if _, err := p.store.root.Stat("."); err != nil {
		return errors.Join(ErrChanged, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, node := range p.nodes {
		if err := node.version.check(node.root); err != nil {
			return err
		}
	}
	if !named {
		return ctx.Err()
	}
	live, err := os.OpenRoot(p.store.path)
	if err != nil {
		return errors.Join(ErrChanged, err)
	}
	if err := errors.Join(p.nodes[0].version.check(live), live.Close()); err != nil {
		return err
	}
	for _, node := range p.nodes[1:] {
		live, _, err := p.store.parent(node.relative+"/directory-selection-placeholder", false)
		if err != nil {
			return errors.Join(ErrChanged, err)
		}
		if err := errors.Join(node.version.check(live), live.Close()); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (p *directoryPathSelection) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	for i := len(p.nodes) - 1; i >= 0; i-- {
		p.closeErr = errors.Join(p.closeErr, p.nodes[i].release())
	}
	p.nodes = nil
	p.store = nil
	return p.closeErr
}

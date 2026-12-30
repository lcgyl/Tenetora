//go:build windows

package safeio

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"path"
	"strings"
)

const windowsRuntimeSkeletonFormat = "tenetora-windows-runtime-skeleton-v1"

func windowsRuntimeSkeletonCopy(p WindowsRuntimeSkeletonProof) WindowsRuntimeSkeletonProof {
	p.Nodes = append([]runtimePreparedNode(nil), p.Nodes...)
	p.Security = append([]string(nil), p.Security...)
	return p
}

// PublishWindowsRuntimeSkeleton builds the five fixed private directories at
// their original final names. No executable-containing directory ever moves.
// Resume authenticates the entire recorded prefix before any further writes.
// A crash before a creation checkpoint preserves the unrecorded object.
func (s *Store) PublishWindowsRuntimeSkeleton(ctx context.Context, name string, previous *WindowsRuntimeSkeletonProof, authorize func(WindowsRuntimeSkeletonProof) error) (WindowsRuntimeSkeletonProof, WindowsReleaseStoreOutcome, error) {
	return s.publishWindowsRuntimeSkeleton(ctx, name, nil, previous, authorize)
}

// PublishWindowsRuntimeSkeletonFromEmpty consumes an original empty-directory
// publication already issued by the enclosing coordinator. It never adopts an
// existing directory from its name or contents. The caller must retain that
// original coordinator exclusion and authenticated issued proof across restart.
func (s *Store) PublishWindowsRuntimeSkeletonFromEmpty(ctx context.Context, name string, issued EmptyDirectoryProof, previous *WindowsRuntimeSkeletonProof, authorize func(WindowsRuntimeSkeletonProof) error) (WindowsRuntimeSkeletonProof, WindowsReleaseStoreOutcome, error) {
	return s.publishWindowsRuntimeSkeleton(ctx, name, &issued, previous, authorize)
}
func (s *Store) publishWindowsRuntimeSkeleton(ctx context.Context, name string, issued *EmptyDirectoryProof, previous *WindowsRuntimeSkeletonProof, authorize func(WindowsRuntimeSkeletonProof) error) (proof WindowsRuntimeSkeletonProof, out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "runtime-skeleton-creation"
	out.RecoveryPath = name
	defer func() {
		if returned != nil {
			out.Durable = false
			out.RecoveryRequired = out.RecoveryRequired || out.TargetWrites || out.MaybeCreated
			returned = &WindowsReleaseStoreError{out, returned}
		}
	}()
	if err := mutationContext(ctx); err != nil {
		return proof, out, err
	}
	if _, err := windowsLeaf(name); err != nil || authorize == nil {
		return proof, out, errors.Join(ErrChanged, err)
	}
	selected, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return proof, out, err
	}
	tree := &windowsRuntimeTree{parent: selected}
	defer func() {
		out.MaybeCreated = out.MaybeCreated || tree.uncertain
		returned = errors.Join(returned, tree.close())
	}()
	proof = WindowsRuntimeSkeletonProof{Format: windowsRuntimeSkeletonFormat, Root: s.Fingerprint(), Path: name, ParentID: selected.id.String(), ParentSecurity: selected.security}
	issuedStart := issued != nil && previous == nil
	if issued != nil {
		const prefix = ".tenetora-mode-dir-"
		token := strings.TrimPrefix(issued.Temporary, prefix)
		decoded, decodeErr := hex.DecodeString(token)
		if issued.Path != name || issued.ParentID != selected.id.String() || !nativeProofID(issued.NativeID) || !strings.HasPrefix(issued.Temporary, prefix) || decodeErr != nil || len(decoded) != 16 || path.Dir(issued.Temporary) != "." {
			return proof, out, ErrChanged
		}
		if previous != nil && previous.NativeRootID() != issued.NativeID {
			return proof, out, ErrChanged
		}
	}
	checkpoint := func() error {
		proof.Nodes = nil
		proof.Security = nil
		for _, created := range tree.nodes {
			state, err := windowsRuntimePreparedNode(created)
			if err != nil {
				return err
			}
			proof.Nodes = append(proof.Nodes, state)
			proof.Security = append(proof.Security, contentDigest([]byte(created.private)))
		}
		return authorize(windowsRuntimeSkeletonCopy(proof))
	}
	recorded := 0
	if previous != nil {
		if previous.Format != proof.Format || previous.Root != proof.Root || previous.Path != name || previous.ParentID != proof.ParentID || previous.ParentSecurity != proof.ParentSecurity || len(previous.Nodes) < 1 || len(previous.Nodes) > 5 || len(previous.Security) != len(previous.Nodes) {
			return proof, out, ErrChanged
		}
		proof = windowsRuntimeSkeletonCopy(*previous)
		recorded = len(proof.Nodes)
	} else if issuedStart {
		recorded = 1 // This exact original root was created by the outer coordinator.
	} else if _, err := s.root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = fs.ErrExist
		}
		return proof, out, err
	}
	defer func() {
		out.TargetWrites = out.TargetWrites || len(tree.nodes) > recorded
	}()
	names := []string{"", "releases", "state", "state/go-v1", "state/go-v1/release-store"}
	for index, relative := range names {
		parent := s.root
		leaf := name
		if index > 0 {
			leaf = path.Base(relative)
			parent = tree.nodes[0].root
			for _, node := range tree.nodes {
				if node.relative == path.Dir(relative) {
					parent = node.root
					break
				}
			}
		}
		create := index >= recorded
		if create && len(tree.nodes) > 0 {
			if err := tree.check(ctx); err != nil {
				return proof, out, err
			}
		}
		node, err := tree.add(ctx, parent, leaf, relative, nil, true, create)
		if create && node != nil {
			out.TargetWrites = true
		}
		if err != nil {
			return proof, out, err
		}
		if index == 0 && issuedStart {
			if node.id.String() != issued.NativeID {
				return proof, out, ErrChanged
			}
			if err := tree.check(ctx); err != nil {
				return proof, out, err
			}
			if err := tree.flushDirectories(ctx); err != nil {
				return proof, out, err
			}
			if err := windowsSyncDirectory(s.root); err != nil {
				return proof, out, err
			}
			if err := checkpoint(); err != nil {
				return proof, out, err
			}
			if err := tree.check(ctx); err != nil {
				return proof, out, err
			}
			continue
		}
		if !create {
			state, err := windowsRuntimePreparedNode(node)
			if err != nil || state != proof.Nodes[index] || contentDigest([]byte(node.private)) != proof.Security[index] {
				return proof, out, errors.Join(ErrChanged, err)
			}
			if index == recorded-1 {
				if err := tree.check(ctx); err != nil {
					return proof, out, err
				}
			}
			continue
		}
		if err := tree.flushDirectories(ctx); err != nil {
			return proof, out, err
		}
		if err := windowsSyncDirectory(s.root); err != nil {
			return proof, out, err
		}
		if err := checkpoint(); err != nil {
			return proof, out, err
		}
		if err := tree.check(ctx); err != nil {
			return proof, out, err
		}
	}
	if err := tree.flushDirectories(ctx); err != nil {
		return proof, out, err
	}
	if err := windowsSyncDirectory(s.root); err != nil {
		return proof, out, err
	}
	if err := tree.check(ctx); err != nil {
		return proof, out, err
	}
	out.Durable = true
	out.Phase = "runtime-skeleton-complete"
	return proof, out, nil
}

// CheckWindowsRuntimeSkeletonDirectories validates only the five original
// directory objects and their selected parent. The domain must additionally
// authenticate all subsequently created files, links and complete inventory.
// This method never refreshes a creation checkpoint from current names.
func (s *Store) CheckWindowsRuntimeSkeletonDirectories(ctx context.Context, proof WindowsRuntimeSkeletonProof) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if proof.Format != windowsRuntimeSkeletonFormat || proof.Root != s.Fingerprint() || len(proof.Nodes) != 5 || len(proof.Security) != 5 {
		return ErrChanged
	}
	if _, err := windowsLeaf(proof.Path); err != nil {
		return err
	}
	selected, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return err
	}
	tree := &windowsRuntimeTree{parent: selected}
	defer func() { returned = errors.Join(returned, tree.close()) }()
	if selected.id.String() != proof.ParentID || selected.security != proof.ParentSecurity {
		return ErrChanged
	}
	for index, relative := range []string{"", "releases", "state", "state/go-v1", "state/go-v1/release-store"} {
		parent, leaf := s.root, proof.Path
		if index > 0 {
			parent = tree.nodes[0].root
			leaf = path.Base(relative)
			for _, node := range tree.nodes {
				if node.relative == path.Dir(relative) {
					parent = node.root
					break
				}
			}
		}
		node, err := tree.add(ctx, parent, leaf, relative, nil, true, false)
		if err != nil {
			return err
		}
		actual, err := windowsRuntimePreparedNode(node)
		if err != nil || actual != proof.Nodes[index] || contentDigest([]byte(node.private)) != proof.Security[index] {
			return errors.Join(ErrChanged, err)
		}
	}
	for _, node := range tree.nodes {
		if err := tree.checkNode(ctx, node); err != nil {
			return err
		}
	}
	return tree.parent.check(ctx)
}

//go:build windows

package safeio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
)

const windowsImmutableReleaseFormat = "tenetora-windows-immutable-release-creation-v1"

// WindowsImmutableReleaseProof is a checkpoint issued from original exclusive
// creations. A domain must persist it in its authenticated original transaction;
// matching names, bytes, or a caller-reconstructed checkpoint grant no recovery
// authority. Nodes are a prefix of the four fixed original objects, never an
// arbitrary inventory. The version remains inactive until the domain publishes
// its separately proven current entry.
type WindowsImmutableReleaseProof struct {
	Format         string                `json:"format"`
	Home           string                `json:"home"`
	HomeID         string                `json:"home_id"`
	ParentID       string                `json:"parent_id"`
	ParentSecurity string                `json:"parent_security"`
	ReleaseID      string                `json:"release_id"`
	ManifestSHA256 string                `json:"manifest_sha256"`
	Nodes          []runtimePreparedNode `json:"nodes"`
	Security       []string              `json:"security"`
}

func windowsImmutableProofCopy(p WindowsImmutableReleaseProof) WindowsImmutableReleaseProof {
	p.Nodes = append([]runtimePreparedNode(nil), p.Nodes...)
	p.Security = append([]string(nil), p.Security...)
	return p
}

func windowsImmutableReleaseImage(image WindowsReleaseStoreImage) (WindowsReleaseStoreImage, error) {
	if !privateRuntimeRelease.MatchString(image.ReleaseID) || len(image.ReleaseID) <= 65 || image.ReleaseID[len(image.ReleaseID)-64:] != image.ManifestSHA256 || contentDigest(image.Manifest) != image.ManifestSHA256 || len(image.Manifest) == 0 || len(image.Manifest) > 262144 || len(image.Binary) == 0 || len(image.Binary) > 64*1024*1024 {
		return image, ErrChanged
	}
	image.Binary = bytes.Clone(image.Binary)
	image.Manifest = bytes.Clone(image.Manifest)
	return image, nil
}

func windowsImmutableCheckpoint(ctx context.Context, tree *windowsRuntimeTree, p WindowsImmutableReleaseProof) (WindowsImmutableReleaseProof, error) {
	if err := tree.check(ctx); err != nil {
		return p, err
	}
	p.Nodes = nil
	p.Security = nil
	for _, node := range tree.nodes {
		state, err := windowsRuntimePreparedNode(node)
		if err != nil {
			return p, err
		}
		if !node.directory && (node.durable == nil || *node.durable != state) {
			return p, ErrChanged
		}
		p.Nodes = append(p.Nodes, state)
		p.Security = append(p.Security, contentDigest([]byte(node.private)))
	}
	return p, nil
}

// PublishWindowsImmutableRelease creates under the exclusive final version
// name. It never renames an EXE-containing tree. Every added object is checked,
// flushed and checkpointed before the next creation; resumption first checks
// all recorded IDs, native versions, DACLs, parents and the complete inventory.
// Unknown objects at any unrecorded name remain untouched, even with equal bytes.
func (s *Store) PublishWindowsImmutableRelease(ctx context.Context, image WindowsReleaseStoreImage, previous *WindowsImmutableReleaseProof, authorize func(WindowsImmutableReleaseProof) error) (WindowsImmutableReleaseProof, WindowsReleaseStoreOutcome, error) {
	return s.publishWindowsImmutableRelease(ctx, image, previous, authorize, nil)
}
func (s *Store) publishWindowsImmutableRelease(ctx context.Context, image WindowsReleaseStoreImage, previous *WindowsImmutableReleaseProof, authorize func(WindowsImmutableReleaseProof) error, afterNodeCreated func(*windowsRuntimeNode)) (proof WindowsImmutableReleaseProof, out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "immutable-version-creation"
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
	if authorize == nil {
		return proof, out, ErrChanged
	}
	var err error
	image, err = windowsImmutableReleaseImage(image)
	if err != nil {
		return proof, out, err
	}
	out.RecoveryPath = "releases/" + image.ReleaseID
	parent, name, err := s.parent("releases/"+image.ReleaseID, false)
	if err != nil {
		return proof, out, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return proof, out, err
	}
	tree := &windowsRuntimeTree{parent: selected, afterNodeCreated: afterNodeCreated}
	defer func() {
		out.MaybeCreated = out.MaybeCreated || tree.uncertain
		returned = errors.Join(returned, tree.close())
	}()
	homeID, err := windowsStoreDirectoryID(ctx, s.root)
	if err != nil {
		return proof, out, err
	}
	proof = WindowsImmutableReleaseProof{Format: windowsImmutableReleaseFormat, Home: s.Fingerprint(), HomeID: homeID, ParentID: selected.id.String(), ParentSecurity: selected.security, ReleaseID: image.ReleaseID, ManifestSHA256: image.ManifestSHA256}
	recorded := 0
	if previous != nil {
		if previous.Format != proof.Format || previous.Home != proof.Home || previous.HomeID != homeID || previous.ParentID != proof.ParentID || previous.ParentSecurity != proof.ParentSecurity || previous.ReleaseID != image.ReleaseID || previous.ManifestSHA256 != image.ManifestSHA256 || len(previous.Nodes) < 1 || len(previous.Nodes) > 4 || len(previous.Security) != len(previous.Nodes) {
			return proof, out, ErrChanged
		}
		proof = windowsImmutableProofCopy(*previous)
		recorded = len(proof.Nodes)
	} else if _, err := parent.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			err = fs.ErrExist
		}
		return proof, out, err
	}
	defer func() {
		out.TargetWrites = out.TargetWrites || len(tree.nodes) > recorded
	}()
	for index := 0; index < 4; index++ {
		nodeParent := parent
		nodeName, relative := "", ""
		var content []byte
		directory := index < 2
		switch index {
		case 0:
			nodeName = name
		case 1:
			nodeParent = tree.nodes[0].root
			nodeName = "bin"
			relative = "bin"
		case 2:
			nodeParent = tree.nodes[1].root
			nodeName = "tenetora.exe"
			relative = "bin/tenetora.exe"
			content = image.Binary
		case 3:
			nodeParent = tree.nodes[0].root
			nodeName = "manifest.json"
			relative = "manifest.json"
			content = image.Manifest
		}
		create := index >= recorded
		// On resumption, select the full recorded inventory before attempting even
		// the next exclusive create. This rejects late files without writing data.
		if create && len(tree.nodes) > 0 {
			if err := tree.check(ctx); err != nil {
				return proof, out, err
			}
		}
		node, err := tree.add(ctx, nodeParent, nodeName, relative, content, directory, create)
		if create && node != nil {
			out.TargetWrites = true
		}
		if err != nil {
			return proof, out, err
		}
		if !create {
			expected := proof.Nodes[index]
			actual, err := windowsRuntimePreparedNode(node)
			if err != nil || actual != expected || contentDigest([]byte(node.private)) != proof.Security[index] {
				return proof, out, errors.Join(ErrChanged, err)
			}
			if !directory {
				node.durable = &expected
				if err := windowsRuntimeSealNode(ctx, node); err != nil {
					return proof, out, err
				}
			}
			if index == recorded-1 {
				if err := tree.check(ctx); err != nil {
					return proof, out, err
				}
			}
			continue
		}
		if !directory {
			if err := tree.flushFile(ctx, node); err != nil {
				return proof, out, err
			}
			if err := windowsRuntimeSealNode(ctx, node); err != nil {
				return proof, out, err
			}
		}
		if err := tree.flushDirectories(ctx); err != nil {
			return proof, out, err
		}
		if err := windowsSyncDirectory(parent); err != nil {
			return proof, out, err
		}
		proof, err = windowsImmutableCheckpoint(ctx, tree, proof)
		if err != nil {
			return proof, out, err
		}
		if len(tree.nodes) == 4 {
			out.ReleasePublished = true
		}
		out.RecoveryPath = "releases/" + image.ReleaseID
		if err := authorize(windowsImmutableProofCopy(proof)); err != nil {
			return proof, out, err
		}
		if err := tree.check(ctx); err != nil {
			return proof, out, err
		}
	}
	// File barriers above are original native-version facts, including across
	// restart. Directory and parent barriers are observed again before success.
	if err := tree.flushDirectories(ctx); err != nil {
		return proof, out, err
	}
	if err := windowsSyncDirectory(parent); err != nil {
		return proof, out, err
	}
	barrier, err := windowsStoreObservedRelease(ctx, tree, image.ReleaseID, tree.nodes[2], tree.nodes[3])
	if err != nil {
		return proof, out, err
	}
	if err := tree.check(ctx); err != nil {
		return proof, out, err
	}
	out.ReleaseProof = &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: homeID}
	out.ReleasePublished = true
	out.Durable = true
	out.RecoveryRequired = false
	out.Phase = "immutable-version-complete"
	return proof, out, nil
}

// CheckWindowsImmutableRelease is a read-only consumer of the original complete
// creation checkpoint. It validates identities, native file versions, DACLs,
// bytes, parents and exact inventory; it performs no file or directory flush and
// does not grant a new durability claim. Mapped executables require only reads.
func (s *Store) CheckWindowsImmutableRelease(ctx context.Context, image WindowsReleaseStoreImage, proof WindowsImmutableReleaseProof) error {
	if len(proof.Nodes) != 4 {
		return ErrChanged
	}
	return s.CheckWindowsImmutableReleasePrefix(ctx, image, proof)
}

// CheckWindowsImmutableReleasePrefix authenticates only the original recorded
// creation prefix, including its complete current inventory. An unrecorded
// same-byte child is unknown data. This method creates and flushes nothing.
func (s *Store) CheckWindowsImmutableReleasePrefix(ctx context.Context, image WindowsReleaseStoreImage, proof WindowsImmutableReleaseProof) (returned error) {
	image, err := windowsImmutableReleaseImage(image)
	if err != nil {
		return err
	}
	if proof.ReleaseID != image.ReleaseID || proof.ManifestSHA256 != image.ManifestSHA256 {
		return ErrChanged
	}
	return s.checkWindowsImmutableReleaseCheckpoint(ctx, &image, proof)
}

// CheckWindowsImmutableReleaseCheckpoint reads only the original objects in a
// transaction-issued creation prefix. It does not authorize a source or further
// creation: the writer must still compare its explicit verified image. This is
// used before recovery has reacquired that image, including a prefix without a
// manifest. Every present byte is bound to the recorded native version and ID.
func (s *Store) CheckWindowsImmutableReleaseCheckpoint(ctx context.Context, proof WindowsImmutableReleaseProof) error {
	return s.checkWindowsImmutableReleaseCheckpoint(ctx, nil, proof)
}

func (s *Store) checkWindowsImmutableReleaseCheckpoint(ctx context.Context, image *WindowsReleaseStoreImage, proof WindowsImmutableReleaseProof) (returned error) {
	return s.checkWindowsImmutableReleaseCheckpointAt(ctx, image, proof, "releases/"+proof.ReleaseID, nil)
}

func (s *Store) checkWindowsImmutableReleaseCheckpointAt(ctx context.Context, image *WindowsReleaseStoreImage, proof WindowsImmutableReleaseProof, relative string, location *WindowsReleaseRetirementLocation) (returned error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if proof.Format != windowsImmutableReleaseFormat || proof.Home != s.Fingerprint() || !privateRuntimeRelease.MatchString(proof.ReleaseID) || len(proof.ReleaseID) <= 65 || proof.ReleaseID[len(proof.ReleaseID)-64:] != proof.ManifestSHA256 || len(proof.Nodes) < 1 || len(proof.Nodes) > 4 || len(proof.Security) != len(proof.Nodes) {
		return ErrChanged
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return err
	}
	tree := &windowsRuntimeTree{parent: selected}
	defer func() { returned = errors.Join(returned, tree.close()) }()
	homeID, err := windowsStoreDirectoryID(ctx, s.root)
	expectedParentID, expectedParentSecurity := proof.ParentID, proof.ParentSecurity
	if location != nil && relative == location.Captured {
		expectedParentID, expectedParentSecurity = location.CapturedParents[0].ID, location.CapturedPrivateSeal
	}
	if err != nil || homeID != proof.HomeID || selected.id.String() != expectedParentID || selected.security != expectedParentSecurity {
		return errors.Join(ErrChanged, err)
	}
	return checkWindowsImmutableNodes(ctx, tree, parent, name, image, proof)
}

// The caller validates the domain and exact selected parent first. This core
// only verifies original nodes; it grants no location or publication authority.
func checkWindowsImmutableNodes(ctx context.Context, tree *windowsRuntimeTree, parent *os.Root, name string, image *WindowsReleaseStoreImage, proof WindowsImmutableReleaseProof) (returned error) {
	for index := 0; index < len(proof.Nodes); index++ {
		nodeParent := parent
		nodeName, relative := name, ""
		var content []byte
		switch index {
		case 1:
			nodeParent = tree.nodes[0].root
			nodeName = "bin"
			relative = "bin"
		case 2:
			nodeParent = tree.nodes[1].root
			nodeName = "tenetora.exe"
			relative = "bin/tenetora.exe"
			if image != nil {
				content = image.Binary
			}
		case 3:
			nodeParent = tree.nodes[0].root
			nodeName = "manifest.json"
			relative = "manifest.json"
			if image != nil {
				content = image.Manifest
			}
		}
		if image == nil && index >= 2 {
			expected := proof.Nodes[index]
			limit := int64(64 * 1024 * 1024)
			if index == 3 {
				limit = 262144
			}
			if expected.Size <= 0 || expected.Size > limit {
				return ErrChanged
			}
			file, id, err := windowsRuntimeReadOnly(ctx, nodeParent, nodeName, true)
			if err != nil {
				return err
			}
			// Keep this seal until tree's own native selection and final check
			// finish. A second open never supplies replacement authority.
			defer func() { returned = errors.Join(returned, file.Close()) }()
			if id.String() != expected.ID {
				return ErrChanged
			}
			content, err = io.ReadAll(io.LimitReader(file, expected.Size+1))
			if err != nil || int64(len(content)) != expected.Size || contentDigest(content) != expected.SHA256 {
				return errors.Join(ErrChanged, err)
			}
			if index == 3 && contentDigest(content) != proof.ManifestSHA256 {
				return ErrChanged
			}
		}
		node, err := tree.add(ctx, nodeParent, nodeName, relative, content, index < 2, false)
		if err != nil {
			return err
		}
		expected := proof.Nodes[index]
		actual, err := windowsRuntimePreparedNode(node)
		if err != nil || actual != expected || contentDigest([]byte(node.private)) != proof.Security[index] {
			return errors.Join(ErrChanged, err)
		}
		if !node.directory {
			node.durable = &expected
			if err := windowsRuntimeSealNode(ctx, node); err != nil {
				return err
			}
		}
	}
	return tree.check(ctx)
}

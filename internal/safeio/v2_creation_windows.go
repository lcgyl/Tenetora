package safeio

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
)

const windowsV2CreationFormat = "tenetora-windows-v2-creation-v1"

// A caller persists every actual creation checkpoint in its original owner
// before permitting the next create. Matching names or bytes supply no resume.
type WindowsV2CreationProof struct {
	Format         string                `json:"format"`
	Home           string                `json:"home"`
	Name           string                `json:"name"`
	ParentID       string                `json:"parent_id"`
	ParentSecurity string                `json:"parent_security"`
	ReleaseID      string                `json:"release_id"`
	BinarySHA256   string                `json:"binary_sha256"`
	ManifestSHA256 string                `json:"manifest_sha256"`
	ReceiptSHA256  string                `json:"receipt_sha256"`
	Nodes          []runtimePreparedNode `json:"nodes"`
	Security       []string              `json:"security"`
}

func windowsV2CreationCopy(p WindowsV2CreationProof) WindowsV2CreationProof {
	p.Nodes = append([]runtimePreparedNode(nil), p.Nodes...)
	p.Security = append([]string(nil), p.Security...)
	return p
}

// PublishWindowsV2Runtime creates the genuine fixed V2 tree under its exclusive
// final name. No EXE-containing directory is renamed. Unknown entries are never
// overwritten or removed, including an unrecorded matching creation prefix.
func (s *Store) PublishWindowsV2Runtime(ctx context.Context, name string, image PrivateRuntimeImage, previous *WindowsV2CreationProof, issue func(WindowsV2CreationProof) error) (proof WindowsV2CreationProof, out WindowsReleaseStoreOutcome, returned error) {
	return s.publishWindowsV2Runtime(ctx, name, image, previous, issue, nil)
}

func (s *Store) publishWindowsV2Runtime(ctx context.Context, name string, image PrivateRuntimeImage, previous *WindowsV2CreationProof, issue func(WindowsV2CreationProof) error, afterNodeCreated func(*windowsRuntimeNode)) (proof WindowsV2CreationProof, out WindowsReleaseStoreOutcome, returned error) {
	out.Phase = "v2-original-creation"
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
	if err := ValidateComponent(name); err != nil {
		return proof, out, err
	}
	if issue == nil {
		return proof, out, ErrChanged
	}
	sealed, err := sealPrivateRuntimeImage(image)
	if err != nil {
		return proof, out, err
	}
	parent, err := selectWindowsCreationParent(ctx, s.root)
	if err != nil {
		return proof, out, err
	}
	tree := &windowsRuntimeTree{parent: parent, afterNodeCreated: afterNodeCreated}
	defer func() {
		out.MaybeCreated = out.MaybeCreated || tree.uncertain
		returned = errors.Join(returned, tree.close())
	}()
	proof = WindowsV2CreationProof{Format: windowsV2CreationFormat, Home: contentDigest([]byte(filepath.Join(s.Path(), name))), Name: name, ParentID: parent.id.String(), ParentSecurity: parent.security, ReleaseID: sealed.ReleaseID, BinarySHA256: contentDigest(sealed.Binary), ManifestSHA256: contentDigest(sealed.Manifest), ReceiptSHA256: contentDigest(sealed.Receipt)}
	recorded := 0
	if previous != nil {
		base := windowsV2CreationCopy(*previous)
		base.Nodes = nil
		base.Security = nil
		if base.Format != proof.Format || base.Home != proof.Home || base.Name != proof.Name || base.ParentID != proof.ParentID || base.ParentSecurity != proof.ParentSecurity || base.ReleaseID != proof.ReleaseID || base.BinarySHA256 != proof.BinarySHA256 || base.ManifestSHA256 != proof.ManifestSHA256 || base.ReceiptSHA256 != proof.ReceiptSHA256 || len(previous.Nodes) < 1 || len(previous.Nodes) > 10 || len(previous.Security) != len(previous.Nodes) {
			return proof, out, ErrChanged
		}
		proof = windowsV2CreationCopy(*previous)
		recorded = len(proof.Nodes)
	} else if _, err := s.root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return proof, out, errors.Join(fs.ErrExist, err)
	}
	out.RecoveryPath = name
	// add/writePrepared can create and retain a node before a later operation
	// returns no node. Actual creation remains true across every later error.
	defer func() { out.TargetWrites = out.TargetWrites || len(tree.nodes) > recorded }()
	checkpoint := func() error {
		if err := tree.check(ctx); err != nil {
			return err
		}
		proof.Nodes = nil
		proof.Security = nil
		for _, node := range tree.nodes {
			state, err := windowsRuntimePreparedNode(node)
			if err != nil {
				return err
			}
			if !node.directory && (node.durable == nil || *node.durable != state) {
				return ErrChanged
			}
			proof.Nodes = append(proof.Nodes, state)
			proof.Security = append(proof.Security, contentDigest([]byte(node.private)))
		}
		if err := issue(windowsV2CreationCopy(proof)); err != nil {
			return err
		}
		return tree.check(ctx)
	}
	for index := 0; index < 9; index++ {
		parentRoot := s.root
		leaf, relative := name, ""
		var data []byte
		directory := index < 5
		switch index {
		case 1:
			parentRoot = tree.nodes[0].root
			leaf = "bin"
			relative = "bin"
		case 2:
			parentRoot = tree.nodes[0].root
			leaf = "releases"
			relative = "releases"
		case 3:
			parentRoot = tree.nodes[2].root
			leaf = sealed.ReleaseID
			relative = "releases/" + leaf
		case 4:
			parentRoot = tree.nodes[3].root
			leaf = "bin"
			relative = tree.nodes[3].relative + "/bin"
		case 5:
			parentRoot = tree.nodes[4].root
			leaf = "tenetora.exe"
			relative = tree.nodes[4].relative + "/" + leaf
			data = sealed.Binary
		case 6:
			parentRoot = tree.nodes[3].root
			leaf = "manifest.json"
			relative = tree.nodes[3].relative + "/" + leaf
			data = sealed.Manifest
		case 7:
			parentRoot = tree.nodes[1].root
			leaf = "tenetora.exe"
			relative = "bin/tenetora.exe"
			data = sealed.Binary
		case 8:
			parentRoot = tree.nodes[0].root
			leaf = "runtime-installation.json"
			relative = leaf
			data = sealed.Receipt
		}
		create := index >= recorded
		if create && len(tree.nodes) > 0 {
			if err := tree.check(ctx); err != nil {
				return proof, out, err
			}
		}
		node, err := tree.add(ctx, parentRoot, leaf, relative, data, directory, create)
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
		if err := windowsSyncDirectory(s.root); err != nil {
			return proof, out, err
		}
		if err := checkpoint(); err != nil {
			return proof, out, err
		}
	}
	if recorded == 10 {
		if err := tree.readPrepared(ctx); err != nil {
			return proof, out, err
		}
		if len(tree.nodes) != 10 {
			return proof, out, ErrChanged
		}
		node := tree.nodes[9]
		actual, err := windowsRuntimePreparedNode(node)
		if err != nil || actual != proof.Nodes[9] || contentDigest([]byte(node.private)) != proof.Security[9] {
			return proof, out, errors.Join(ErrChanged, err)
		}
		expected := proof.Nodes[9]
		node.durable = &expected
		if err := windowsRuntimeSealNode(ctx, node); err != nil {
			return proof, out, err
		}
	} else {
		if err := tree.check(ctx); err != nil {
			return proof, out, err
		}
		if err := tree.writePrepared(ctx); err != nil {
			return proof, out, err
		}
		out.TargetWrites = true
		if err := tree.flushDirectories(ctx); err != nil {
			return proof, out, err
		}
		if err := windowsSyncDirectory(s.root); err != nil {
			return proof, out, err
		}
		if err := checkpoint(); err != nil {
			return proof, out, err
		}
	}
	if err := tree.check(ctx); err != nil {
		return proof, out, err
	}
	selected, err := tree.preparedNodes(ctx)
	if err != nil {
		return proof, out, err
	}
	if err := decodeRuntimePrepared(tree.nodes[9].content, parent.id.String(), selected); err != nil {
		return proof, out, err
	}
	if err := tree.flushDirectories(ctx); err != nil {
		return proof, out, err
	}
	if err := windowsSyncDirectory(s.root); err != nil {
		return proof, out, err
	}
	barrier, err := windowsStoreObservedRelease(ctx, tree, sealed.ReleaseID, tree.nodes[5], tree.nodes[6])
	if err != nil {
		return proof, out, err
	}
	out.ReleaseProof = &WindowsReleaseStoreReleaseProof{barrier: barrier, rootID: tree.nodes[0].id.String()}
	out.SourceVerified = true
	out.ReleasePublished = true
	out.Published = true
	out.Committed = true
	out.Durable = true
	out.RecoveryRequired = false
	out.Phase = "v2-original-complete"
	return proof, out, nil
}

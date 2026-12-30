package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
)

type windowsBeforeImmutableNode struct {
	Path           string                    `json:"path"`
	ID             string                    `json:"id"`
	Security       string                    `json:"security"`
	Attributes     uint32                    `json:"attributes"`
	ParentID       string                    `json:"parent_id,omitempty"`
	ParentSecurity string                    `json:"parent_security,omitempty"`
	File           WindowsHandoffFileVersion `json:"file"`
	SHA256         string                    `json:"sha256,omitempty"`
}

func windowsBeforeReleaseReferences(ctx context.Context, before *WindowsReleaseStorePrevious) (refs [64]string, count int, expected map[string]runtimePreparedNode, returned error) {
	read := func(n int) ([]byte, error) {
		if !before.versions[n].Before.Present {
			return nil, ErrChanged
		}
		for _, file := range before.session.files {
			if file != nil && !file.closed && file.name == path.Base(windowsStorePaths[n]) && file.version() == before.versions[n].Before {
				return file.raw, file.check(ctx)
			}
		}
		return nil, ErrChanged
	}
	expected = map[string]runtimePreparedNode{}
	if before.versions[4].Before.Present {
		raw, err := read(4)
		if err != nil {
			return refs, 0, nil, err
		}
		state, err := decodeWindowsStoreSettlement(raw)
		if err != nil {
			return refs, 0, nil, err
		}
		rootID, rootErr := windowsStoreDirectoryID(ctx, before.session.store.root)
		parent, _, parentErr := before.session.parent(windowsStoreState)
		if rootErr != nil || parentErr != nil {
			return refs, 0, nil, errors.Join(rootErr, parentErr)
		}
		stateID, stateErr := windowsStoreDirectoryID(ctx, parent)
		if stateErr != nil {
			return refs, 0, nil, stateErr
		}
		if state.Root != before.session.store.Fingerprint() || state.RootID != rootID || state.StateID != stateID || len(state.Releases) < 1 || len(state.Releases) > len(refs) {
			return refs, 0, nil, ErrChanged
		}
		for n, release := range state.Releases {
			refs[n] = release.ReleaseID
			for _, node := range []runtimePreparedNode{release.Binary, release.Manifest} {
				if _, duplicate := expected[node.Path]; duplicate {
					return refs, 0, nil, ErrChanged
				}
				expected[node.Path] = node
			}
		}
		return refs, len(state.Releases), expected, nil
	}
	raw, err := read(3)
	if err != nil {
		return refs, 0, nil, err
	}
	var receipt struct {
		Format         string `json:"format"`
		ReleaseID      string `json:"release_id"`
		ManifestSHA256 string `json:"manifest_sha256"`
	}
	// The nativeinstall reader validates the complete V2 wire and launcher.
	// This collector only obtains the immutable member from its held bytes.
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return refs, 0, nil, err
	}
	if receipt.Format != "tenetora-native-install-v2" || !privateRuntimeRelease.MatchString(receipt.ReleaseID) || !strings.HasSuffix(receipt.ReleaseID, "-"+receipt.ManifestSHA256) || !windowsStoreDigest.MatchString(receipt.ManifestSHA256) {
		return refs, 0, nil, ErrChanged
	}
	refs[0] = receipt.ReleaseID
	return refs, 1, expected, nil
}

func validWindowsBeforeReleaseSet(refs [64]string, count int) bool {
	if count < 1 || count > len(refs) {
		return false
	}
	seen := map[string]bool{}
	for n, name := range refs {
		if n >= count {
			if name != "" {
				return false
			}
			continue
		}
		if !privateRuntimeRelease.MatchString(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

// Every original immutable directory identity/profile and file native version
// contributes to this digest. Child timestamps on directories may change when
// the separately authenticated producer creates its new release.
func (s *Store) windowsBeforeReleaseInventory(ctx context.Context, refs [64]string, count int, expected map[string]runtimePreparedNode) (digest string, returned error) {
	if !validWindowsBeforeReleaseSet(refs, count) {
		return "", ErrChanged
	}
	metadata := map[string]*MetadataVersion{}
	type fileObservation struct {
		name     string
		input    *InputVersion
		version  windowsPublicationChangeVersion
		security string
	}
	var inputs []fileObservation
	defer func() {
		for _, value := range inputs {
			returned = errors.Join(returned, value.input.Close())
		}
		for _, value := range metadata {
			returned = errors.Join(returned, value.Close())
		}
	}()
	nodes := []windowsBeforeImmutableNode{}
	dirs := []string{".", "releases"}
	for _, name := range refs[:count] {
		dirs = append(dirs, "releases/"+name, "releases/"+name+"/bin")
	}
	for _, name := range dirs {
		m, err := s.SelectDirectoryMetadata(ctx, name, MetadataPrivateOwned)
		if err != nil {
			return "", err
		}
		metadata[name] = m
		facts, err := m.Facts()
		if err != nil || facts.Kind != "directory" {
			return "", errors.Join(ErrChanged, err)
		}
		security, err := windowsSecuritySnapshot(m.state.object.file)
		if err != nil {
			return "", err
		}
		nodes = append(nodes, windowsBeforeImmutableNode{Path: name, ID: facts.NativeID, Security: security, Attributes: facts.Attributes &^ uint32(0x20)})
	}
	var files []string
	for _, release := range refs[:count] {
		files = append(files, "releases/"+release+"/bin/tenetora.exe", "releases/"+release+"/manifest.json")
	}
	for _, name := range files {
		m, err := s.SelectMetadata(ctx, name, MetadataPrivateOwned)
		if err != nil {
			if name == PrivateRuntimePreparedPath && errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrChanged) && !errors.Is(err, ErrFixedPending) {
				nodes = append(nodes, windowsBeforeImmutableNode{Path: name})
				continue
			}
			return "", err
		}
		metadata[name] = m
		limit := int64(64 * 1024 * 1024)
		if path.Base(name) == "manifest.json" || name == PrivateRuntimePreparedPath {
			limit = 262144
		}
		beforeVersion, err := windowsPublicationVersion(m.state.object.file)
		if err != nil {
			return "", err
		}
		beforeSecurity, err := windowsSecuritySnapshot(m.state.object.file)
		if err != nil {
			return "", err
		}
		raw, input, err := s.SelectInputFromMetadata(ctx, name, limit, m)
		if err != nil {
			return "", err
		}
		inputs = append(inputs, fileObservation{name, input, beforeVersion, beforeSecurity})
		v, err := windowsPublicationVersion(input.state.input.file)
		if err != nil {
			return "", err
		}
		security, err := windowsSecuritySnapshot(input.state.input.file)
		if err != nil {
			return "", err
		}
		if v != beforeVersion || security != beforeSecurity {
			return "", ErrChanged
		}
		sha := contentDigest(raw)
		if original, ok := expected[name]; ok {
			actual := runtimePreparedNode{Path: name, ID: v.id, SHA256: sha, Size: v.size, WriteTime: v.write, ChangeTime: v.change, Attributes: v.attributes}
			if actual != original {
				return "", ErrChanged
			}
		}
		parent := metadata[path.Dir(name)]
		facts, err := parent.Facts()
		if err != nil {
			return "", err
		}
		parentSecurity, err := windowsSecuritySnapshot(parent.state.object.file)
		if err != nil {
			return "", err
		}
		nodes = append(nodes, windowsBeforeImmutableNode{Path: name, ID: v.id, Security: security, Attributes: v.attributes, ParentID: facts.NativeID, ParentSecurity: parentSecurity, File: WindowsHandoffFileVersion{v.id, v.creation, v.write, v.change, v.size, v.attributes, v.links}, SHA256: sha})
	}
	for _, value := range inputs {
		if err := value.input.Check(ctx, s, value.name); err != nil {
			return "", err
		}
		v, err := windowsPublicationVersion(value.input.state.input.file)
		if err != nil {
			return "", err
		}
		security, err := windowsSecuritySnapshot(value.input.state.input.file)
		if err != nil {
			return "", err
		}
		if v != value.version || security != value.security {
			return "", ErrChanged
		}
	}
	for name, m := range metadata {
		var err error
		if m.state.observation.facts.Kind == "directory" {
			err = m.CheckDirectory(ctx, s, name)
		} else {
			err = m.Check(ctx, s, name)
		}
		if err != nil {
			return "", err
		}
	}
	sort.Slice(nodes, func(a, b int) bool { return nodes[a].Path < nodes[b].Path })
	raw, err := json.Marshal(nodes)
	if err != nil {
		return "", err
	}
	return contentDigest(raw), nil
}

// The saved original set supplies identity/bytes/profile authority. One extra
// release is admitted only by the original producer's complete current prefix.
func (s *Store) CheckWindowsBeforeReleaseInventory(ctx context.Context, p WindowsStoreBeforePublication, extra *WindowsImmutableReleaseProof) (returned error) {
	if p.Format != "tenetora-windows-copy-before-v3" || p.Home != s.Fingerprint() || !windowsStoreDigest.MatchString(p.ReleaseInventory) || !validWindowsBeforeReleaseSet(p.Releases, p.ReleaseCount) {
		return ErrChanged
	}
	root, err := s.SelectDirectoryMetadata(ctx, ".", MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	facts, err := root.Facts()
	if err != nil {
		return err
	}
	security, err := windowsSecuritySnapshot(root.state.object.file)
	if err != nil {
		return err
	}
	if p.Directories[0].Path != "." || facts.NativeID != p.Directories[0].ID || security != p.Directories[0].Security {
		return ErrChanged
	}
	if extra != nil && p.ReleaseCount >= len(p.Releases) {
		return ErrChanged
	}
	actual, err := s.windowsBeforeReleaseInventory(ctx, p.Releases, p.ReleaseCount, nil)
	if err != nil || actual != p.ReleaseInventory {
		return errors.Join(ErrChanged, err)
	}
	allowed := map[string]bool{}
	for _, name := range p.Releases[:p.ReleaseCount] {
		allowed[name] = true
		entries, err := s.ReadDirBounded(ctx, "releases/"+name, 3)
		if err != nil {
			return err
		}
		if len(entries) != 2 || entries[0].Name() != "bin" || !entries[0].IsDir() || entries[1].Name() != "manifest.json" || !entries[1].Type().IsRegular() {
			return ErrChanged
		}
		binary, err := s.ReadDirBounded(ctx, "releases/"+name+"/bin", 2)
		if err != nil {
			return err
		}
		if len(binary) != 1 || binary[0].Name() != "tenetora.exe" || !binary[0].Type().IsRegular() {
			return ErrChanged
		}
	}
	if extra != nil {
		if allowed[extra.ReleaseID] || extra.Home != p.Home || extra.HomeID != p.Directories[0].ID {
			return ErrChanged
		}
		if err := s.CheckWindowsImmutableReleaseCheckpoint(ctx, *extra); err != nil {
			return err
		}
		allowed[extra.ReleaseID] = true
	}
	entries, err := s.ReadDirBounded(ctx, "releases", 65)
	if err != nil {
		return err
	}
	if len(entries) != len(allowed) {
		return ErrChanged
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 || !allowed[entry.Name()] {
			return ErrChanged
		}
	}
	again, err := s.windowsBeforeReleaseInventory(ctx, p.Releases, p.ReleaseCount, nil)
	if err != nil || again != p.ReleaseInventory {
		return errors.Join(ErrChanged, err)
	}
	return errors.Join(ctx.Err(), root.CheckDirectory(ctx, s, "."))
}

package installunit

import (
	"context"
	"errors"
	"path"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const zcodePrivateTreeLimit = 2048

// Only original private metadata identities enter the checkpoint tree hash.
// Publication/removal progress is a recoverable cursor over that fixed set.
type zcodePrivateFile struct {
	Path        string                   `json:"path"`
	NativeID    string                   `json:"native_id"`
	SHA256      string                   `json:"sha256"`
	Mode        uint32                   `json:"mode"`
	Publication *safeio.PublicationProof `json:"publication,omitempty"`
	Removal     *safeio.RemovalProof     `json:"removal,omitempty"`
}
type zcodePrivateDirectory struct {
	Path     string `json:"path"`
	NativeID string `json:"native_id"`
}
type zcodePrivateTree struct {
	RootID      string                  `json:"root_id"`
	Files       []zcodePrivateFile      `json:"files"`
	Directories []zcodePrivateDirectory `json:"directories"`
}

// The existing completed transfer semantic reader runs before this snapshot.
// This additionally rejects unknown notes, temporary carriers and unreferenced
// capture-family paths instead of turning them into collectible user data.
func (s *selected) snapshotTransferPrivateTree(ctx context.Context, record zcodeTransferRecord) (zcodePrivateTree, error) {
	root := transferRootPath(s.zcodePrincipal(), record.intent.ID)
	allowedCapture := map[string]bool{}
	var old receipt
	if strictjson.Decode(record.intent.OldReceipt, &old) != nil {
		return zcodePrivateTree{}, ErrConflict
	}
	for _, p := range old.Resources {
		if old.ZCode != nil && strings.HasPrefix(p.Path, old.ZCode.CacheRoot+"/") {
			allowedCapture[digest([]byte(p.Path))] = true
		}
	}
	if record.intent.Old.Binding.TargetID != record.intent.New.Binding.TargetID {
		allowedCapture[digest([]byte(path.Join(record.intent.Old.Binding.Target, "cli/plugins/installed_plugins.json")))] = true
	}
	allowedFile := func(name string) bool {
		if name == "intent.json" || name == "commit.json" || name == "progress.json" || name == "settled.json" || name == "registry-retired.json" {
			return true
		}
		parts := strings.Split(name, "/")
		return len(parts) == 3 && parts[0] == "captures" && allowedCapture[parts[1]] && strings.HasSuffix(parts[2], ".json") && hashPattern.MatchString(strings.TrimSuffix(parts[2], ".json"))
	}
	allowedDirectory := func(name string) bool {
		if name == "." || name == "captures" {
			return true
		}
		parts := strings.Split(name, "/")
		return len(parts) == 2 && parts[0] == "captures" && allowedCapture[parts[1]]
	}
	return s.snapshotPrivateTree(ctx, root, allowedFile, allowedDirectory)
}

func (s *selected) snapshotPrivateTree(ctx context.Context, root string, allowedFile, allowedDirectory func(string) bool) (value zcodePrivateTree, returned error) {
	seen := 0
	var walk func(string) error
	walk = func(relative string) error {
		seen++
		if seen > zcodePrivateTreeLimit {
			return ErrConflict
		}
		if !allowedDirectory(relative) {
			return errUnprovenRetirement
		}
		name := root
		if relative != "." {
			name = path.Join(root, relative)
		}
		meta, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
		if err != nil {
			return err
		}
		facts, err := meta.Facts()
		closeErr := meta.Close()
		if err != nil || closeErr != nil || !privateFactsMatch(facts, "directory", 0700) {
			return errors.Join(ErrConflict, err, closeErr)
		}
		if relative == "." {
			value.RootID = facts.NativeID
		} else {
			value.Directories = append(value.Directories, zcodePrivateDirectory{relative, facts.NativeID})
		}
		entries, err := s.home.ReadDirBounded(ctx, name, zcodePrivateTreeLimit)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			rel := entry.Name()
			if relative != "." {
				rel = path.Join(relative, rel)
			}
			if entry.IsDir() {
				if err := walk(rel); err != nil {
					return err
				}
				continue
			}
			seen++
			if seen > zcodePrivateTreeLimit || !allowedFile(rel) {
				return errUnprovenRetirement
			}
			raw, input, err := s.zcodeSelectPrivateInput(ctx, s.home, path.Join(root, rel), maxMetadataBytes)
			if err != nil {
				return err
			}
			facts, err := input.Facts()
			checkErr := input.Check(ctx, s.home, path.Join(root, rel))
			closeErr := input.Close()
			if err != nil || checkErr != nil || closeErr != nil || facts.SHA256 != digest(raw) {
				return errors.Join(ErrConflict, err, checkErr, closeErr)
			}
			value.Files = append(value.Files, zcodePrivateFile{Path: rel, NativeID: facts.NativeID, SHA256: facts.SHA256, Mode: 0600})
		}
		return nil
	}
	if err := walk("."); err != nil {
		return value, err
	}
	sort.Slice(value.Files, func(a, b int) bool { return value.Files[a].Path < value.Files[b].Path })
	sort.Slice(value.Directories, func(a, b int) bool { return value.Directories[a].Path < value.Directories[b].Path })
	return value, nil
}

func (s *selected) snapshotCheckpointPrivateTree(ctx context.Context, c zcodeCheckpointInput) (zcodePrivateTree, error) {
	root := path.Dir(c.name)
	w, err := readWire(ctx, s.home, path.Join(root, "publication.json"))
	if err != nil {
		return zcodePrivateTree{}, err
	}
	defer w.close()
	var published zcodeCheckpointPublication
	if !w.present || strictjson.Decode(w.raw, &published) != nil || published.Format != zcodeCheckpointFormat || published.SHA256 != digest(c.raw) || !s.validCheckpointPublication(c.name, published.Proof) {
		return zcodePrivateTree{}, ErrRecovery
	}
	if err := s.home.CheckPublication(ctx, published.Proof); err != nil {
		return zcodePrivateTree{}, err
	}
	allowed := map[string]bool{"checkpoint.json": true, "publication.json": true, path.Base(published.Proof.Anchor): true, path.Base(published.Proof.Temporary): true}
	tree, err := s.snapshotPrivateTree(ctx, root, func(name string) bool { return allowed[name] }, func(name string) bool { return name == "." })
	if err != nil {
		return tree, err
	}
	if tree.RootID != published.Proof.ParentID {
		return tree, ErrRecovery
	}
	for _, f := range tree.Files {
		if f.Path == "checkpoint.json" || f.Path == path.Base(published.Proof.Anchor) || f.Path == path.Base(published.Proof.Temporary) {
			if f.NativeID != published.Proof.FileID || f.SHA256 != published.Proof.SHA {
				return tree, ErrRecovery
			}
		}
	}
	return tree, nil
}

func (s *selected) verifyPrivateTree(ctx context.Context, root string, tree zcodePrivateTree) error {
	allowedFiles := map[string]zcodePrivateFile{}
	allowedDirectories := map[string]string{".": tree.RootID}
	for _, f := range tree.Files {
		if !canonicalZcodeRelative(f.Path) || !nativeIDPattern.MatchString(f.NativeID) || !hashPattern.MatchString(f.SHA256) || f.Mode != 0600 {
			return ErrConflict
		}
		allowedFiles[f.Path] = f
	}
	for _, d := range tree.Directories {
		if !canonicalZcodeRelative(d.Path) || !nativeIDPattern.MatchString(d.NativeID) {
			return ErrConflict
		}
		allowedDirectories[d.Path] = d.NativeID
	}
	observed, err := s.snapshotPrivateTree(ctx, root, func(name string) bool { _, ok := allowedFiles[name]; return ok }, func(name string) bool { _, ok := allowedDirectories[name]; return ok })
	if err != nil {
		return err
	}
	if observed.RootID != tree.RootID || len(observed.Files) != len(tree.Files) || len(observed.Directories) != len(tree.Directories) || checkpointCanonicalTreeHash(observed.Files, observed.Directories) != checkpointCanonicalTreeHash(tree.Files, tree.Directories) {
		return ErrRecovery
	}
	return nil
}

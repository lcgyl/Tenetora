//go:build windows

package safeio

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"path"
	"reflect"
)

// WindowsReleaseRetirementProgress carries only original creator-bound native
// states and completed directory steps. The domain journal authenticates it.
type WindowsReleaseRetirementProgress struct {
	Files       []WindowsRetirementFile `json:"files"`
	BinRemoved  bool                    `json:"bin_removed"`
	RootRemoved bool                    `json:"root_removed"`
}

func releaseRetirementFileName(location WindowsReleaseRetirementLocation, i int) string {
	if i == 0 {
		return location.Captured + "/manifest.json"
	}
	return location.Captured + "/bin/tenetora.exe"
}

func (s *Store) SelectWindowsReleaseRetirementFiles(ctx context.Context, original WindowsImmutableReleaseProof, location WindowsReleaseRetirementLocation) (files []WindowsRetirementFile, returned error) {
	if err := s.CheckWindowsReleaseRetirementImage(ctx, original, location, location.Captured); err != nil {
		return nil, err
	}
	for i, index := range []int{3, 2} {
		name := releaseRetirementFileName(location, i)
		metadata, err := s.SelectMetadata(ctx, name, MetadataPrivateOwned)
		if err != nil {
			return nil, err
		}
		_, input, err := s.SelectInputFromMetadata(ctx, name, 64*1024*1024, metadata)
		if err != nil {
			return nil, errors.Join(err, metadata.Close())
		}
		p, err := s.SelectWindowsRetirementFile(ctx, name, input)
		if err := errors.Join(err, input.Close(), metadata.Close()); err != nil {
			return nil, err
		}
		node := original.Nodes[index]
		if p.ID != node.ID || p.SHA256 != node.SHA256 || p.Size != node.Size || p.Write != node.WriteTime || p.Change != node.ChangeTime || p.Attributes != node.Attributes || p.Links != 1 || p.OriginalLinks != 1 || p.NativeStep != 0 || p.OriginalChange != p.Change {
			return nil, ErrChanged
		}
		files = append(files, p)
		if err := s.CheckWindowsReleaseRetirementImage(ctx, original, location, location.Captured); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func (s *Store) selectReleaseRetirementDirectory(ctx context.Context, name string, id, securityHash string) (*MetadataVersion, error) {
	m, err := s.SelectDirectoryMetadata(ctx, name, MetadataPrivateOwned)
	if err != nil {
		return nil, err
	}
	facts, err := m.Facts()
	if err != nil || facts.Kind != "directory" || facts.NativeID != id || contentDigest([]byte(m.state.observation.private)) != securityHash {
		return nil, errors.Join(ErrChanged, err, m.Close())
	}
	if err := m.CheckDirectory(ctx, s, name); err != nil {
		return nil, errors.Join(err, m.Close())
	}
	return m, nil
}

func validReleaseRetirementDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && value == hex.EncodeToString(raw)
}

func releaseRetirementFileShape(p WindowsRetirementFile, location WindowsReleaseRetirementLocation, original WindowsImmutableReleaseProof, i int) bool {
	if p.Creation <= 0 || p.Change <= 0 || !validReleaseRetirementDigest(p.Security) {
		return false
	}
	extra := 1
	if i == 1 {
		extra = 2
	}
	if len(p.Parents) != len(location.CapturedParents)+extra {
		return false
	}
	if i == 1 && (p.Parents[0].Path != location.Captured+"/bin" || p.Parents[0].ID != original.Nodes[1].ID) {
		return false
	}
	root := p.Parents[extra-1]
	if root.Path != location.Captured || root.ID != original.Nodes[0].ID {
		return false
	}
	for _, parent := range p.Parents {
		if parent.ID == "" || !validReleaseRetirementDigest(parent.Security) {
			return false
		}
	}
	return reflect.DeepEqual(p.Parents[extra:], location.CapturedParents)
}

func (s *Store) checkReleaseRetirementNames(ctx context.Context, dir string, names map[string]bool) error {
	entries, err := s.ReadDirBounded(ctx, dir, len(names))
	if err != nil {
		return err
	}
	if len(entries) != len(names) {
		return ErrChanged
	}
	for _, e := range entries {
		if !names[e.Name()] {
			return ErrChanged
		}
	}
	return nil
}

// CheckWindowsReleaseRetirementProgress authenticates the original identities,
// native versions and exact inventory after known single-link file steps. It
// never accepts a fresh time/link baseline for an unrecorded operation.
func (s *Store) CheckWindowsReleaseRetirementProgress(ctx context.Context, original WindowsImmutableReleaseProof, location WindowsReleaseRetirementLocation, progress WindowsReleaseRetirementProgress) error {
	return s.checkWindowsReleaseRetirementProgress(ctx, original, location, progress, nil)
}

// afterDirectories is a bounded same-package observation seam only.
func (s *Store) checkWindowsReleaseRetirementProgress(ctx context.Context, original WindowsImmutableReleaseProof, location WindowsReleaseRetirementLocation, progress WindowsReleaseRetirementProgress, afterDirectories func() error) (returned error) {
	if err := s.checkWindowsReleaseRetirementLocation(ctx, original, location, location.Captured); err != nil {
		return err
	}
	if len(progress.Files) != 2 || progress.RootRemoved && !progress.BinRemoved {
		return ErrChanged
	}
	for i, index := range []int{3, 2} {
		p, node := progress.Files[i], original.Nodes[index]
		if p.Path != releaseRetirementFileName(location, i) || p.ID != node.ID || p.SHA256 != node.SHA256 || p.Size != node.Size || p.Write != node.WriteTime || p.Attributes != node.Attributes || p.OriginalLinks != 1 || p.OriginalChange != node.ChangeTime || p.NativeStep > 1 || p.Links+p.NativeStep != 1 {
			return ErrChanged
		}
		if !releaseRetirementFileShape(p, location, original, i) {
			return ErrChanged
		}
		if p.NativeStep == 0 && p.Change != node.ChangeTime {
			return ErrChanged
		}
		if progress.BinRemoved && p.Links != 0 {
			return ErrChanged
		}
	}
	if progress.RootRemoved {
		if _, err := s.EntryKind(location.Captured); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
		return nil
	}
	root, err := s.selectReleaseRetirementDirectory(ctx, location.Captured, original.Nodes[0].ID, original.Security[0])
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, root.Close()) }()
	var bin *MetadataVersion
	defer func() {
		if bin != nil {
			returned = errors.Join(returned, bin.Close())
		}
	}()
	rootNames := map[string]bool{}
	if !progress.BinRemoved {
		rootNames["bin"] = true
	}
	if progress.Files[0].Links != 0 {
		rootNames["manifest.json"] = true
	}
	if err := s.checkReleaseRetirementNames(ctx, location.Captured, rootNames); err != nil {
		return err
	}
	if progress.BinRemoved {
		if _, err := s.EntryKind(location.Captured + "/bin"); !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(ErrChanged, err)
		}
	} else {
		bin, err = s.selectReleaseRetirementDirectory(ctx, location.Captured+"/bin", original.Nodes[1].ID, original.Security[1])
		if err != nil {
			return err
		}
		binNames := map[string]bool{}
		if progress.Files[1].Links != 0 {
			binNames["tenetora.exe"] = true
		}
		if err := s.checkReleaseRetirementNames(ctx, location.Captured+"/bin", binNames); err != nil {
			return err
		}
	}
	if afterDirectories != nil {
		if err := afterDirectories(); err != nil {
			return err
		}
	}
	for i, p := range progress.Files {
		if p.Links == 0 {
			if _, err := s.EntryKind(p.Path); !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(ErrChanged, err)
			}
			continue
		}
		if progress.BinRemoved || progress.RootRemoved {
			return ErrChanged
		}
		m, err := s.SelectMetadata(ctx, p.Path, MetadataPrivateOwned)
		if err != nil {
			return err
		}
		index := 3
		if i == 1 {
			index = 2
		}
		if contentDigest([]byte(m.state.observation.private)) != original.Security[index] {
			return errors.Join(ErrChanged, m.Close())
		}
		_, input, err := s.SelectInputFromMetadata(ctx, p.Path, 64*1024*1024, m)
		if err != nil {
			return errors.Join(err, m.Close())
		}
		err = s.CheckWindowsRetirementFile(ctx, p, p.Path, input)
		if err := errors.Join(err, input.Close(), m.Close()); err != nil {
			return err
		}
		if len(p.Parents) == 0 || path.Dir(p.Path) != p.Parents[0].Path {
			return ErrChanged
		}
	}
	if err := s.checkWindowsReleaseRetirementLocation(ctx, original, location, location.Captured); err != nil {
		return err
	}
	if err := root.CheckDirectory(ctx, s, location.Captured); err != nil {
		return err
	}
	if err := s.checkReleaseRetirementNames(ctx, location.Captured, rootNames); err != nil {
		return err
	}
	if bin != nil {
		if err := bin.CheckDirectory(ctx, s, location.Captured+"/bin"); err != nil {
			return err
		}
		binNames := map[string]bool{}
		if progress.Files[1].Links != 0 {
			binNames["tenetora.exe"] = true
		}
		if err := s.checkReleaseRetirementNames(ctx, location.Captured+"/bin", binNames); err != nil {
			return err
		}
	}
	return nil
}

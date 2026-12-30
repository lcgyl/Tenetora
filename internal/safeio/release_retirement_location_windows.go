//go:build windows

package safeio

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"reflect"
)

const windowsReleaseRetiredPath = "state/go-v1/release-cleanup/retired"

// WindowsReleaseRetirementLocation is a read-only observation to be bound to
// the original owner journal BEFORE a move. It neither owns either directory
// nor permits adoption of a newly observed release or replacement parent.
type WindowsReleaseRetirementLocation struct {
	Home                string                    `json:"home"`
	OriginalSHA256      string                    `json:"original_sha256"`
	Source              string                    `json:"source"`
	Captured            string                    `json:"captured"`
	SourceParents       []WindowsRetirementParent `json:"source_parents"`
	CapturedParents     []WindowsRetirementParent `json:"captured_parents"`
	CapturedPrivateSeal string                    `json:"captured_private_seal"`
}

func releaseRetirementOriginalSHA(proof WindowsImmutableReleaseProof) (string, error) {
	raw, err := json.Marshal(proof)
	return contentDigest(raw), err
}

func (s *Store) PrepareWindowsReleaseRetirementLocation(ctx context.Context, original WindowsImmutableReleaseProof) (location WindowsReleaseRetirementLocation, returned error) {
	if len(original.Nodes) != 4 || len(original.Security) != 4 {
		return location, ErrChanged
	}
	if err := s.CheckWindowsImmutableReleaseCheckpoint(ctx, original); err != nil {
		return location, err
	}
	location.Home, location.Source, location.Captured = s.Fingerprint(), "releases/"+original.ReleaseID, windowsReleaseRetiredPath
	var err error
	location.OriginalSHA256, err = releaseRetirementOriginalSHA(original)
	if err != nil {
		return location, err
	}
	if _, err := s.EntryKind(location.Captured); !errors.Is(err, fs.ErrNotExist) {
		return location, errors.Join(ErrChanged, err)
	}
	location.SourceParents, err = s.windowsRetirementParents(ctx, location.Source)
	if err != nil {
		return location, err
	}
	location.CapturedParents, err = s.windowsRetirementParents(ctx, location.Captured)
	if err != nil {
		return location, err
	}
	parent, _, err := s.parent(location.Captured, false)
	if err != nil {
		return location, err
	}
	defer func() { returned = errors.Join(returned, parent.Close()) }()
	selected, err := selectWindowsCreationParent(ctx, parent)
	if err != nil {
		return location, err
	}
	guard := &windowsRuntimeTree{parent: selected}
	defer func() { returned = errors.Join(returned, guard.close()) }()
	location.CapturedPrivateSeal = selected.security
	if err := s.checkWindowsReleaseRetirementLocation(ctx, original, location, location.Source); err != nil {
		return location, err
	}
	// The source's same original versions must still match after selecting
	// both parent chains. No observation here becomes a new content baseline.
	return location, s.CheckWindowsImmutableReleaseCheckpoint(ctx, original)
}

func (s *Store) checkWindowsReleaseRetirementLocation(ctx context.Context, original WindowsImmutableReleaseProof, location WindowsReleaseRetirementLocation, relative string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sha, err := releaseRetirementOriginalSHA(original)
	if err != nil || location.Home != s.Fingerprint() || location.Home != original.Home || location.OriginalSHA256 != sha ||
		location.Source != "releases/"+original.ReleaseID || location.Captured != windowsReleaseRetiredPath ||
		(relative != location.Source && relative != location.Captured) || len(original.Nodes) != 4 || len(original.Security) != 4 ||
		len(location.SourceParents) < 2 || len(location.SourceParents) > 16 || len(location.CapturedParents) < 2 || len(location.CapturedParents) > 16 ||
		location.SourceParents[0].Path != "releases" || location.SourceParents[0].ID != original.ParentID ||
		location.CapturedParents[0].Path != path.Dir(location.Captured) || location.CapturedPrivateSeal == "" ||
		location.CapturedPrivateSeal != location.CapturedParents[0].Security {
		return errors.Join(ErrChanged, err)
	}
	oldRoot := location.SourceParents[len(location.SourceParents)-1]
	newRoot := location.CapturedParents[len(location.CapturedParents)-1]
	if oldRoot.Path != "." || oldRoot.ID != original.HomeID || !reflect.DeepEqual(oldRoot, newRoot) {
		return ErrChanged
	}
	if err := s.checkWindowsRetirementParents(ctx, location.Source, location.SourceParents); err != nil {
		return err
	}
	if err := s.checkWindowsRetirementParents(ctx, location.Captured, location.CapturedParents); err != nil {
		return err
	}
	parentPath := path.Dir(location.Captured)
	metadata, err := s.SelectDirectoryMetadata(ctx, parentPath, MetadataPrivateOwned)
	if err != nil {
		return err
	}
	facts, factsErr := metadata.Facts()
	err = errors.Join(factsErr, metadata.CheckDirectory(ctx, s, parentPath), metadata.Close())
	if err != nil || !facts.OwnerVerified || facts.Kind != "directory" || facts.NativeID != location.CapturedParents[0].ID {
		return errors.Join(ErrChanged, err)
	}
	absent := location.Captured
	if relative == location.Captured {
		absent = location.Source
	}
	if _, err := s.EntryKind(absent); !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrChanged, err)
	}
	return nil
}

// CheckWindowsReleaseRetirementImage checks the complete four-node image
// before any file anchor changes its native link version. Both allowed
// locations use the unchanged creator proof. This grants no mutation authority
// and does not accept partial disposal or a refreshed timestamp/link baseline.
func (s *Store) CheckWindowsReleaseRetirementImage(ctx context.Context, original WindowsImmutableReleaseProof, location WindowsReleaseRetirementLocation, relative string) error {
	if err := s.checkWindowsReleaseRetirementLocation(ctx, original, location, relative); err != nil {
		return err
	}
	if err := s.checkWindowsImmutableReleaseCheckpointAt(ctx, nil, original, relative, &location); err != nil {
		return err
	}
	return s.checkWindowsReleaseRetirementLocation(ctx, original, location, relative)
}

package safeio

import (
	"context"
	"io/fs"
	"os"
	"path"
)

type publicationParentKey struct{}
type publicationParentSelection struct {
	store            *Store
	path, parent, id string
	version          *MetadataVersion
}

// PublishModeInDirectory binds a newly published file to a directory already
// recorded by its owner. Re-selecting a foreign replacement at that path is
// rejected before even a temporary file is created there.
func (s *Store) PublishModeInDirectory(ctx context.Context, name, expectedParentID string, content []byte, mode fs.FileMode, authorize func(PublicationProof) error) error {
	if err := mutationContext(ctx); err != nil {
		return err
	}
	if !nativeProofID(expectedParentID) {
		return ErrChanged
	}
	parent := path.Dir(name)
	version, err := s.SelectMetadata(ctx, parent, MetadataOwnedDirectory)
	if err != nil {
		return err
	}
	defer version.Close()
	facts, err := version.Facts()
	if err != nil || facts.NativeID != expectedParentID || !facts.OwnerVerified {
		return ErrChanged
	}
	selected := &publicationParentSelection{store: s, path: name, parent: parent, id: expectedParentID, version: version}
	ctx = context.WithValue(ctx, publicationParentKey{}, selected)
	return s.PublishModeContext(ctx, name, content, mode, authorize)
}
func (s *Store) checkPublicationParent(ctx context.Context, name string, directory *os.Root) error {
	selected, _ := ctx.Value(publicationParentKey{}).(*publicationParentSelection)
	if selected == nil || selected.store != s || selected.path != name {
		return nil
	}
	id, err := DirectoryIdentity(directory)
	if err != nil || id != selected.id {
		return ErrChanged
	}
	return selected.version.CheckDirectory(ctx, s, selected.parent)
}

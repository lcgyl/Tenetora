package safeio

import (
	"context"
	"errors"
	"io/fs"
)

var ErrSymlinkUnsupported = errors.New("native directory symlink mutation is unavailable on this platform")

// SymlinkProof binds the link inode itself; no call follows it to authorize a
// mutation. TargetRoot/TargetID describe the pinned ordinary backing directory
// inside this same store. The domain authenticates its file inventory first.
type SymlinkProof struct {
	Format, Root, Path, Anchor, Temporary, PreviousTemporary, ParentID, FileID, Target, TargetRoot, TargetID, SHA string
	// Windows directory links have one real reparse object, not a directory
	// hard-link alias. Its private regular anchor record is independently bound.
	AnchorFileID  string `json:",omitempty"`
	NativeProfile string `json:",omitempty"`
}

type EmptyDirectoryProof struct{ Path, Temporary, ParentID, NativeID string }

// EntryMode observes only the selected directory entry without following a
// symlink. Its result is a mode-selection fact and never ownership evidence.
func (s *Store) EntryMode(ctx context.Context, relative string) (gateReturned0 fs.FileMode, gateReturnedError error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	parent, name, err := s.parent(relative, false)
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	release, err := fixedReadGateContext(ctx, parent, name)
	if err != nil {
		return 0, err
	}
	defer func() {
		gateReturnedError = mergeCompletion(gateReturnedError, release())
	}()

	info, err := parent.Lstat(name)
	if err != nil {
		return 0, err
	}
	return info.Mode(), nil
}

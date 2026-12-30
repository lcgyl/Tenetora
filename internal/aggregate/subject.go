package aggregate

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/source"
)

// parentSubject combines worktree bytes with the distinct actual index-link
// catalog. Neither child HEAD/content nor HEAD alone can replace this subject.
type parentSubject struct {
	Content source.ContentSnapshot
	Index   source.IndexedLinksSnapshot
}

func captureParentSubject(ctx context.Context, root string, known []string) (parentSubject, error) {
	value := parentSubject{}
	before, err := source.CaptureIndexedLinks(ctx, root)
	if err != nil {
		return value, err
	}
	content, err := source.CaptureWorktree(before.Root, nil, known)
	if err != nil {
		return value, err
	}
	after, err := source.CaptureIndexedLinks(ctx, root)
	if err != nil || after.Fingerprint != before.Fingerprint || len(after.Conflicts) > 0 || content.ProjectSHA256 != after.Project {
		return value, errors.New("aggregate indexed-link/content subject changed during capture")
	}
	return parentSubject{Content: content, Index: after}, ctx.Err()
}
func subjectMatches(subject parentSubject, parent source.ContentSnapshot, links []Link) bool {
	if subject.Content.Fingerprint != parent.Fingerprint || subject.Content.ProjectSHA256 != parent.ProjectSHA256 || len(subject.Index.Pointers) != len(links) {
		return false
	}
	for _, link := range links {
		if subject.Index.Pointers[link.Path] != link.Pointer {
			return false
		}
	}
	return true
}

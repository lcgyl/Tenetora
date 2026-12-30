package safeio

import (
	"context"
	"strings"
)

type artifactPolicyKey struct{}

type ArtifactCheck func(context.Context, string, []string) error

// WithArtifactCheck adds an optional read-only check before a publication
// exposes its sibling carriers. It narrows the ordinary write contract.
func WithArtifactCheck(ctx context.Context, check ArtifactCheck) context.Context {
	return context.WithValue(ctx, artifactPolicyKey{}, check)
}

func checkPublicationArtifacts(ctx context.Context, path string, names ...string) error {
	policy, _ := ctx.Value(artifactPolicyKey{}).(ArtifactCheck)
	if policy == nil {
		return nil
	}
	parent, _ := splitRelative(path)
	selected := make([]string, 0, len(names))
	for _, name := range names {
		selected = append(selected, relativeJoin(parent, name))
	}
	return policy(ctx, path, selected)
}

func checkReplacementArtifacts(ctx context.Context, path, name, temporary, anchor string) error {
	marker := fixedMarker(name)
	staging := marker + ".prepare-" + strings.TrimPrefix(temporary, ".tenetora-write-")
	paths := []string{temporary, marker + "/previous", marker + "/proposal", staging + "/previous",
		staging + "/proposal", fixedCleanupMarker(marker), fixedCleanupMarker(staging)}
	if anchor != "" {
		paths = append(paths, anchor)
	}
	return checkPublicationArtifacts(ctx, path, paths...)
}

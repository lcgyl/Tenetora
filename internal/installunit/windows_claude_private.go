package installunit

import (
	"context"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Only the package roots are private. The selected SDK profile and ordinary
// shared JSON ancestors keep their existing authored-input policy.
func (s *selected) windowsClaudePrivateTree(ctx context.Context, relative string, allowed map[string]bool, empty bool) error {
	return s.marketplacePrivateTree(ctx, relative, allowed, empty)
}

func (s *selected) verifyWindowsClaudeInventory(ctx context.Context, r receipt, extras []safeio.PublicationProof) error {
	if r.Claude == nil {
		return nil
	}
	for _, root := range []string{r.Claude.SourceRoot, r.Claude.CacheRoot} {
		allowed := map[string]bool{}
		for _, p := range append(append([]safeio.PublicationProof(nil), r.Resources...), extras...) {
			if strings.HasPrefix(p.Path, root+"/") {
				allowed[p.Path], allowed[p.Anchor], allowed[p.Temporary] = true, true, true
			}
		}
		if err := s.windowsClaudePrivateTree(ctx, root, allowed, false); err != nil {
			return err
		}
	}
	return nil
}

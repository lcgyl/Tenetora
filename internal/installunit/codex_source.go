package installunit

import (
	"context"
	"errors"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/codexintegration"
)

// This namespace belongs to one selected host unit. It is not an SDK cache or
// a general claim over the host home; only individually published files count.
func (s *selected) codexSourceRoot() string {
	return s.codexSourceRootFor(s.executionIdentity)
}
func (s *selected) codexSourceRootFor(source sourceIdentity) string {
	root := path.Join(s.binding.Target, ".tenetora-go", s.binding.UnitID, "sources", digest(encode(source)))
	if codexCanonicalGlobal(s.options) {
		return path.Join(root, "native")
	}
	return root
}

// Rendering an expected inventory does not validate a runtime or install SDK
// state. The execution path still has to retain/revalidate its source report.
func (s *selected) codexExpectedPackage(source sourceIdentity) (codexintegration.Package, error) {
	if !codexGlobal(s.options.Tool, s.options.Scope) || !validSource(source) {
		return codexintegration.Package{}, ErrUnsupported
	}
	return codexintegration.ExpectedPackage(s.options.Homes.RuntimeHome, source.Version, runtime.GOOS, source.ManifestSHA256, source.SourceSHA256)
}
func codexPackageResources(prefix string, payload codexintegration.Package) ([]resource, error) {
	if len(payload.Files) != 21 {
		return nil, errors.New("Codex native package must contain its exact 21 named resources")
	}
	values := make([]resource, 0, len(payload.Files))
	for name, raw := range payload.Files {
		if name == "" || path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") || len(raw) == 0 || len(raw) > maxFileBytes {
			return nil, ErrConflict
		}
		values = append(values, resource{Path: path.Join(prefix, name), SHA256: digest(raw), Mode: 0600, Content: append([]byte(nil), raw...)})
	}
	slices.SortFunc(values, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return values, nil
}
func (s *selected) codexSourceResources(source sourceIdentity) ([]resource, error) {
	payload, err := s.codexExpectedPackage(source)
	if err != nil {
		return nil, err
	}
	return codexPackageResources(s.codexSourceRootFor(source), payload)
}
func (s *selected) verifyCodexMaterializer(ctx context.Context) error {
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	if candidate := s.options.MachineUpgrade; candidate != nil {
		_, err := s.codexSourceResources(candidate.identity)
		return err
	}
	payload, err := codexintegration.Materialize(ctx, s.options.Homes.RuntimeHome)
	if err != nil {
		return err
	}
	identity := s.sourceIdentity()
	if payload.RuntimeHome != s.options.Homes.RuntimeHome || payload.Version != identity.Version || payload.RuntimeManifestSHA256 != identity.ManifestSHA256 || payload.RuntimeSourceSHA256 != identity.SourceSHA256 {
		return ErrConflict
	}
	expected, err := codexPackageResources(s.codexSourceRootFor(identity), payload)
	if err != nil {
		return err
	}
	pure, err := s.codexSourceResources(identity)
	if err != nil || !sameResourceVersions(expected, pure) {
		return ErrConflict
	}
	return s.checkRoots(ctx, true)
}

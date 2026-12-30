package installunit

import (
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/dshintegration"
)

// DSH has one selected global Cordis profile. Its project requests are routed
// by the planner; this leaf never silently turns a project write into global.
func dshUnitScope(tool, scope string) bool { return tool == "dsh" && scope == "global" }

// dshNativeResources describes only the bundle files. targetPrefix is already
// relative to the caller's selected, locked store; this function neither picks
// a profile nor opens a filesystem or authorizes ownership of existing bytes.
// Profile registration and standalone fallback skills are separate surfaces.
func dshNativeResources(runtimeHome, targetPrefix string, source sourceIdentity) ([]resource, error) {
	if !validSource(source) || targetPrefix == "" || path.Clean(targetPrefix) != targetPrefix || strings.HasPrefix(targetPrefix, "/") || strings.ContainsAny(targetPrefix, "\\:\x00\r\n") {
		return nil, ErrConflict
	}
	for _, part := range strings.Split(targetPrefix, "/") {
		if part == "" || part == "." || part == ".." {
			return nil, ErrConflict
		}
	}
	files, err := dshintegration.ExpectedFiles(runtimeHome, source.Version, runtime.GOOS, source.ManifestSHA256, source.SourceSHA256)
	if err != nil {
		return nil, err
	}
	if len(files) != 17+2*len(tenetora.LifecycleSkills()) {
		return nil, ErrConflict
	}
	resources := make([]resource, 0, len(files))
	for name, raw := range files {
		resources = append(resources, resource{Path: path.Join(targetPrefix, name), SHA256: digest(raw), Mode: 0600, Content: raw})
	}
	slices.SortFunc(resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return resources, nil
}

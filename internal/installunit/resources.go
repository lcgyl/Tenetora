package installunit

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/cursorintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/opencodeintegration"
	"github.com/lcgyl/tenetora/internal/piintegration"
)

func selectedTarget(o Options) (string, error) {
	base := o.Homes.UserHome
	if o.Scope == "project" {
		base = o.Root
	}
	expected := filepath.Join(base, "."+o.Tool, "skills")
	if o.Tool == "agents" && o.Scope == "global" && o.Environment["AGENT_SKILLS_HOME"] != "" {
		expected = o.Environment["AGENT_SKILLS_HOME"]
	}
	if codexProject(o) {
		expected = filepath.Join(base, ".codex")
		if o.codexProjectLayout != nil {
			expected = o.codexProjectLayout.Target
		}
	}
	if dshUnitScope(o.Tool, o.Scope) {
		_, target, native, err := selectDSHInstallation(o)
		if err != nil {
			return "", err
		}
		if !native && (o.RequireFull || !o.AllowSkillsOnly) {
			return "", ErrConflict
		}
		expected = target
	}
	if zcodeGlobal(o.Tool, o.Scope) {
		expected = selectedZcodeHome(o)
	}
	if codexGlobal(o.Tool, o.Scope) {
		expected = environmentstatus.SDKEnvironmentValue(o.Environment, "CODEX_HOME")
		if expected == "" {
			expected = filepath.Join(o.Homes.UserHome, ".codex")
		}
	}
	if claudeGlobal(o.Tool, o.Scope) {
		expected = o.Environment["CLAUDE_CONFIG_DIR"]
		if expected == "" {
			expected = o.Environment["CLAUDE_HOME"]
		}
		if expected == "" {
			expected = filepath.Join(o.Homes.UserHome, ".claude")
		}
	}
	if runtimeAdapter(o.Tool) {
		if o.Scope == "project" {
			expected = filepath.Join(o.Root, "."+o.Tool)
		} else if o.Tool == "cursor" {
			expected = o.Environment["CURSOR_HOME"]
			if expected == "" {
				expected = filepath.Join(o.Homes.UserHome, ".cursor")
			}
		} else if o.Tool == "pi" {
			expected = o.Environment["PI_CODING_AGENT_DIR"]
			if expected == "" {
				expected = filepath.Join(o.Homes.UserHome, ".pi/agent")
			}
		} else {
			expected = o.Environment["OPENCODE_CONFIG_DIR"]
			if expected == "" {
				xdg := o.Environment["XDG_CONFIG_HOME"]
				if xdg == "" {
					xdg = filepath.Join(o.Homes.UserHome, ".config")
				}
				xdgNormalized, err := installregistry.NormalizePath(xdg, o.Homes.UserHome)
				if err != nil {
					return "", err
				}
				expected = filepath.Join(xdgNormalized, "opencode")
			}
		}
	}
	canonical, err := installregistry.NormalizePath(expected, o.Homes.UserHome)
	if err != nil {
		return "", err
	}
	if o.TargetRoot == "" {
		return canonical, nil
	}
	selected, err := installregistry.NormalizePath(o.TargetRoot, o.Homes.UserHome)
	if err != nil {
		return "", err
	}
	if (o.Scope == "project" || runtimeAdapter(o.Tool) || nativeGlobal(o.Tool, o.Scope)) && selected != canonical {
		return "", fmt.Errorf("sdk-source-home-mismatch: %s %s target does not match the selected SDK home", o.Tool, o.Scope)
	}
	return selected, nil
}

func (s *selected) resourcesFromSource(ctx context.Context, targetName, version, manifestSHA, sourceSHA string) ([]resource, error) {
	resources, err := s.baseResourcesFromSource(ctx, targetName, version, manifestSHA, sourceSHA)
	if err != nil {
		return nil, err
	}
	return s.applyLifecycleModes(ctx, resources, sourceIdentity{Version: version, ManifestSHA256: manifestSHA, SourceSHA256: sourceSHA, BinarySHA256: s.executionIdentity.BinarySHA256})
}
func (s *selected) baseResourcesFromSource(ctx context.Context, targetName, version, manifestSHA, sourceSHA string) ([]resource, error) {
	if s.codexProject != nil {
		return s.codexProjectResources(sourceIdentity{Version: version, ManifestSHA256: manifestSHA, SourceSHA256: sourceSHA, BinarySHA256: s.executionIdentity.BinarySHA256})
	}
	if dshUnitScope(s.options.Tool, s.options.Scope) {
		if err := s.initDSH(ctx); err != nil {
			return nil, err
		}
		source := sourceIdentity{Version: version, ManifestSHA256: manifestSHA, SourceSHA256: sourceSHA, BinarySHA256: s.executionIdentity.BinarySHA256}
		spec := s.dshSpec()
		return s.dshResources(source, &spec)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		source := sourceIdentity{Version: version, ManifestSHA256: manifestSHA, SourceSHA256: sourceSHA, BinarySHA256: s.executionIdentity.BinarySHA256}
		spec, err := s.zcodeSpec(source)
		if err != nil {
			return nil, err
		}
		return s.zcodeResources(source, &spec)
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		if s.codex != nil && s.codex.mode == "native" {
			source := sourceIdentity{Version: version, ManifestSHA256: manifestSHA, SourceSHA256: sourceSHA, BinarySHA256: s.executionIdentity.BinarySHA256}
			spec := s.codexSpec(source, "pending")
			return s.codexResources(source, &spec)
		}
		return lifecycleResources(path.Join(targetName, "skills"), version)
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		if s.claude != nil && s.claude.mode == "native" {
			source := sourceIdentity{Version: version, ManifestSHA256: manifestSHA, SourceSHA256: sourceSHA, BinarySHA256: s.executionIdentity.BinarySHA256}
			spec := s.claudeSpec(source, "pending")
			return s.claudeResources(source, &spec)
		}
		return lifecycleResources(path.Join(targetName, "skills"), version)
	}
	if !runtimeAdapter(s.options.Tool) {
		return lifecycleResources(targetName, version)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.runtimeShadow() {
		return lifecycleResources(path.Join(targetName, "skills"), version)
	}
	// Only a pure expected inventory is needed to authenticate this unit's
	// pending intent/receipt. Materialize's broader native-home inspection must
	// run after the retained receipt obligation has been resolved, before any
	// new surface publication or successful user-facing postflight.
	var raw []byte
	var err error
	var name string
	if s.options.Tool == "cursor" {
		raw, err = cursorintegration.ExpectedHooks(s.options.Homes.RuntimeHome, runtime.GOOS)
		name = "hooks.json"
	} else if s.options.Tool == "opencode" {
		raw, err = opencodeintegration.ExpectedResource(s.options.Homes.RuntimeHome, version, runtime.GOOS, manifestSHA, sourceSHA)
		name = "plugins/tenetora.js"
	} else {
		raw, err = piintegration.ExpectedResource(s.options.Homes.RuntimeHome, version, runtime.GOOS, manifestSHA, sourceSHA)
		name = "extensions/tenetora.ts"
	}
	if err != nil {
		return nil, err
	}
	resources, err := lifecycleResources(path.Join(targetName, "skills"), version)
	if err != nil {
		return nil, err
	}
	resources = append(resources, resource{Path: path.Join(targetName, name), SHA256: digest(raw), Mode: 0600, Content: raw})
	slices.SortFunc(resources, func(a, b resource) int { return strings.Compare(a.Path, b.Path) })
	return resources, nil
}

func (s *selected) validateMaterialized(ctx context.Context) error {
	if s.runtimeShadow() {
		if err := s.checkSourceUniverse(ctx); err != nil {
			return err
		}
		if err := s.checkRoots(ctx, true); err != nil {
			return err
		}
		expected, err := s.shadowDesiredResources(s.sourceIdentity(), s.lifecycle)
		if err != nil || !sameResourceVersions(expected, s.resources) {
			return ErrConflict
		}
		s.materialized = true
		return nil
	}
	if s.codexProject != nil {
		return s.validateCodexPolicy(ctx)
	}
	if s.dsh != nil {
		return s.validateDSHMaterialized(ctx)
	}
	if zcodeGlobal(s.options.Tool, s.options.Scope) {
		if err := s.validateZcodePolicy(ctx); err != nil {
			return err
		}
		return s.verifyZcodeMaterializer(ctx)
	}
	if codexGlobal(s.options.Tool, s.options.Scope) {
		if err := s.validateCodexPolicy(ctx); err != nil {
			return err
		}
		if s.codex != nil && s.codex.mode == "native" {
			return s.verifyCodexMaterializer(ctx)
		}
		return nil
	}
	if claudeGlobal(s.options.Tool, s.options.Scope) {
		if err := s.validateClaudePolicy(ctx); err != nil {
			return err
		}
		if s.claude != nil && s.claude.mode == "native" {
			return s.verifyClaudeMaterializer(ctx)
		}
		return nil
	}
	if !runtimeAdapter(s.options.Tool) {
		return nil
	}
	if err := s.checkSourceUniverse(ctx); err != nil {
		return err
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	if candidate := s.options.MachineUpgrade; candidate != nil {
		if err := candidate.verifyWorker(ctx); err != nil {
			return err
		}
		// The current runtime still serves the old source until the machine
		// decision. Render target resources from the verified worker identity
		// while retaining the configured home used by host hooks.
		desired := candidate.identity
		expected, err := s.baseResourcesFromSource(ctx, s.binding.Target, desired.Version, desired.ManifestSHA256, desired.SourceSHA256)
		if err != nil {
			return err
		}
		if len(expected) != len(s.resources) {
			return ErrConflict
		}
		for _, r := range s.resources {
			materializedPath := s.lifecycleMaterializedPath(r.Path)
			if !slices.ContainsFunc(expected, func(value resource) bool {
				return value.Path == materializedPath && value.Mode == r.Mode && value.SHA256 == r.SHA256 && bytes.Equal(value.Content, r.Content)
			}) {
				return ErrConflict
			}
		}
		if err := s.checkRoots(ctx, true); err != nil {
			return err
		}
		s.materialized = true
		return nil
	}
	version, manifestSHA, sourceSHA := s.source.Identity.Version, s.source.Identity.ManifestSHA256, s.source.Identity.SourceSHA256
	var files map[string][]byte
	if s.options.Tool == "cursor" {
		value, err := cursorintegration.Materialize(ctx, s.options.Homes.RuntimeHome)
		if err != nil {
			return err
		}
		if value.Version != version || value.RuntimeManifestSHA256 != manifestSHA || value.RuntimeSourceSHA256 != sourceSHA || value.RuntimeHome != s.options.Homes.RuntimeHome {
			return ErrConflict
		}
		files = value.Files
	} else if s.options.Tool == "opencode" {
		value, err := opencodeintegration.Materialize(ctx, s.options.Homes.RuntimeHome)
		if err != nil {
			return err
		}
		if value.Version != version || value.RuntimeManifestSHA256 != manifestSHA || value.RuntimeSourceSHA256 != sourceSHA || value.RuntimeHome != s.options.Homes.RuntimeHome {
			return ErrConflict
		}
		files = value.Files
	} else {
		value, err := piintegration.Materialize(ctx, s.options.Homes.RuntimeHome)
		if err != nil {
			return err
		}
		if value.Version != version || value.RuntimeManifestSHA256 != manifestSHA || value.RuntimeSourceSHA256 != sourceSHA || value.RuntimeHome != s.options.Homes.RuntimeHome {
			return ErrConflict
		}
		files = value.Files
	}
	if len(files) != len(s.resources) || len(files) > 128 {
		return ErrConflict
	}
	for _, r := range s.resources {
		name := strings.TrimPrefix(s.lifecycleMaterializedPath(r.Path), s.binding.Target+"/")
		raw, ok := files[name]
		if !ok || !bytes.Equal(raw, r.Content) || digest(raw) != r.SHA256 {
			return ErrConflict
		}
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return err
	}
	s.materialized = true
	return nil
}

func (s *selected) resourceDirectories() []string {
	resources := append([]resource{}, s.resources...)
	if s.lifecycle != nil {
		for _, item := range s.lifecycle.Skills {
			if item.Kind == "symlink" {
				resources = append(resources, resource{Path: item.Path})
			}
		}
	}
	return resourceDirectoriesFor(s.binding.Target, resources)
}
func resourceDirectoriesFor(target string, resources []resource) []string {
	seen := map[string]bool{}
	for _, r := range resources {
		for directory := path.Dir(r.Path); directory != target && directory != "."; directory = path.Dir(directory) {
			seen[directory] = true
		}
	}
	values := []string{}
	for directory := range seen {
		values = append(values, directory)
	}
	slices.SortFunc(values, func(a, b string) int {
		depth := strings.Count(a, "/") - strings.Count(b, "/")
		if depth != 0 {
			return depth
		}
		return strings.Compare(a, b)
	})
	return values
}

func (s *selected) exclusiveSkillDirectory(directory string) bool {
	if s.lifecycleBackingDirectory(directory) {
		return true
	}
	// A global native fallback owns only its 18 named skill files. User notes
	// in those loose directories are neither native package input nor cleanup
	// authority, and must survive a later native transition.
	if nativeGlobal(s.options.Tool, s.options.Scope) {
		return false
	}
	base := s.binding.Target
	if runtimeAdapter(s.options.Tool) {
		base = path.Join(base, "skills")
	}
	if path.Dir(directory) != base {
		return false
	}
	return slices.Contains(tenetora.LifecycleSkills(), path.Base(directory))
}

func (s *selected) legacyRuntimePaths() []string {
	if s.options.Tool == "opencode" {
		return []string{path.Join(s.binding.Target, "plugin/tenetora.js"), path.Join(s.binding.Target, "plugin/tenetora.ts"), path.Join(s.binding.Target, "plugin/agent-harness.js"), path.Join(s.binding.Target, "plugin/agent-harness.ts"), path.Join(s.binding.Target, "plugins/agent-harness.js"), path.Join(s.binding.Target, "plugins/agent-harness.ts"), path.Join(s.binding.Target, "plugins/tenetora.ts")}
	}
	if s.options.Tool == "pi" {
		return []string{path.Join(s.binding.Target, "extensions/agent-harness.ts"), path.Join(s.binding.Target, "extensions/agent-harness.js"), path.Join(s.binding.Target, "extensions/tenetora.js")}
	}
	return nil
}

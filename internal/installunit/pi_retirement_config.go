package installunit

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const piSettingsMax = 512 * 1024

func checkPiRetirementReferences(ctx context.Context, s *selected, projects []string, adapter string) error {
	global := s.options
	global.Scope, global.TargetRoot = "global", ""
	directory, err := selectedTarget(global)
	if err != nil {
		return err
	}
	if err := readPiRetirementSettings(ctx, directory, s.options.Homes.UserHome, adapter); err != nil {
		return err
	}
	projects = append(slices.Clone(projects), s.options.Root)
	slices.Sort(projects)
	for _, root := range slices.Compact(projects) {
		canonical, err := installregistry.NormalizePath(root, s.options.Homes.UserHome)
		if err != nil {
			return err
		}
		directory := filepath.Join(canonical, ".pi")
		if err := readPiRetirementSettings(ctx, directory, s.options.Homes.UserHome, adapter); err != nil {
			return err
		}
	}
	return nil
}

func readPiRetirementSettings(ctx context.Context, directory, user, adapter string) (returned error) {
	store, err := safeio.OpenInput(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	if store.Path() != directory {
		return safeio.ErrChanged
	}
	raw, input, err := store.SelectInput(ctx, "settings.json", piSettingsMax, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) && !errors.Is(err, safeio.ErrChanged) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.Join(checkPiRetirementSettings(raw, directory, user, adapter), input.Check(ctx, store, "settings.json"), input.Close())
}

func checkPiRetirementSettings(raw []byte, directory, user, adapter string) error {
	var document map[string]any
	if strictjson.DecodeBounded(raw, &document, piSettingsMax) != nil || document == nil {
		return errors.New("Pi settings cannot be checked for extension references")
	}
	for _, key := range []string{"extensions", "packages"} {
		value, present := document[key]
		if !present {
			continue
		}
		list, ok := value.([]any)
		if !ok {
			return errors.New("Pi extension settings have an unsupported shape")
		}
		for _, item := range list {
			if object, ok := item.(map[string]any); ok && key == "packages" {
				item = object["source"]
			}
			spec, ok := item.(string)
			if !ok || spec == "" {
				return errors.New("Pi extension settings have an unsupported entry")
			}
			if key == "packages" && !filepath.IsAbs(spec) &&
				!strings.HasPrefix(spec, ".") && !strings.HasPrefix(spec, "~") && !strings.HasPrefix(spec, "file:") {
				continue
			}
			if piRetirementReference(spec, directory, user, adapter) {
				return errors.New("Pi user settings or package explicitly reference this extension")
			}
		}
	}
	return nil
}

func piRetirementReference(spec, directory, user, adapter string) bool {
	if strings.HasPrefix(spec, "!") || strings.HasPrefix(spec, "-") {
		return false
	}
	spec = strings.TrimPrefix(strings.TrimPrefix(spec, "+"), "file:")
	if strings.HasPrefix(spec, "~/") || strings.HasPrefix(spec, "~\\") {
		spec = filepath.Join(user, filepath.FromSlash(spec[2:]))
	}
	if !filepath.IsAbs(spec) {
		spec = filepath.Join(directory, filepath.FromSlash(spec))
	}
	// A matching positive glob can keep a dependency on the file. An
	// unresolved glob anchored in another directory is independent.
	if glob := strings.IndexAny(spec, "*?[]{}"); glob >= 0 {
		spec = filepath.Dir(spec[:glob])
	}
	spec = filepath.Clean(spec)
	if inside(spec, adapter) {
		return true
	}
	if canonical, err := installregistry.NormalizePath(spec, user); err == nil {
		return inside(canonical, adapter)
	}
	if canonical, err := filepath.EvalSymlinks(spec); err == nil {
		return inside(canonical, adapter)
	}
	return false
}

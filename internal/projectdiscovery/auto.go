package projectdiscovery

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
)

type AutoRequest struct {
	Homes              installregistry.Homes
	EnvRoots           string
	CurrentProject     string
	RegisteredProjects []string
	IncludeHome        bool
}

var commonProjectDirectories = []string{"Projects", "projects", "workspace", "workspaces", "src", "code", "dev", "repos", "repositories", "work"}

// AutoRoots reads only explicit locators. Process environment and actual account
// home lookup belong to the CLI caller; old inventory paths remain hints only.
func AutoRoots(ctx context.Context, request AutoRequest) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	homes, err := normalHomes(request.Homes)
	if err != nil {
		return nil, err
	}
	candidates := []string{}
	for _, raw := range filepath.SplitList(request.EnvRoots) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		path, err := installregistry.NormalizePath(raw, homes.UserHome)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, path)
	}
	if request.CurrentProject != "" {
		current, err := installregistry.NormalizePath(request.CurrentProject, homes.UserHome)
		if err != nil {
			return nil, err
		}
		store, root, _, err := openSelected(current)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			candidate := hasCandidate(store)
			store.Close()
			root.Close()
			if candidate && !installregistry.IsReservedProjectRoot(current, homes) {
				candidates = append(candidates, filepath.Dir(current))
			}
		}
	}
	for _, raw := range request.RegisteredProjects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path, err := installregistry.CanonicalProjectPath(raw, homes)
		if err == nil {
			candidates = append(candidates, filepath.Dir(path))
		}
	}
	if request.IncludeHome {
		store, root, info, err := openSelected(homes.UserHome)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			file, err := root.Open(".")
			if err != nil {
				store.Close()
				root.Close()
				return nil, err
			}
			visible := []string{}
			for {
				if err := ctx.Err(); err != nil {
					file.Close()
					store.Close()
					root.Close()
					return nil, err
				}
				entries, readErr := file.ReadDir(256)
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), ".") || skipNames[entry.Name()] || entry.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
						continue
					}
					actual, e := entry.Info()
					if e != nil {
						continue
					}
					if actual.IsDir() && actual.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
						visible = append(visible, filepath.Join(homes.UserHome, entry.Name()))
						if len(visible) > MaxAutoRoots {
							file.Close()
							store.Close()
							root.Close()
							return nil, errors.New("automatic discovery exceeds visible home root limit; select explicit roots")
						}
					}
				}
				if readErr != nil {
					if errors.Is(readErr, fs.ErrNotExist) {
						file.Close()
						store.Close()
						root.Close()
						return nil, readErr
					}
					if !errors.Is(readErr, io.EOF) {
						file.Close()
						store.Close()
						root.Close()
						return nil, readErr
					}
					break
				}
			}
			file.Close()
			store.Close()
			root.Close()
			if err := selectedStill(homes.UserHome, info); err != nil {
				return nil, err
			}
			candidates = append(candidates, visible...)
		}
	}
	for _, name := range commonProjectDirectories {
		candidates = append(candidates, filepath.Join(homes.UserHome, name))
	}
	result := []string{}
	identities := []fs.FileInfo{}
	for _, raw := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path, err := installregistry.NormalizePath(raw, homes.UserHome)
		if err != nil || installregistry.IsReservedProjectRoot(path, homes) {
			continue
		}
		store, root, info, err := openSelected(path)
		if err != nil {
			continue
		}
		store.Close()
		root.Close()
		duplicate := false
		for _, old := range identities {
			if os.SameFile(old, info) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			identities = append(identities, info)
			result = append(result, path)
		}
	}
	slices.Sort(result)
	return result, nil
}

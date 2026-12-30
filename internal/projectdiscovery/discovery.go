// Package projectdiscovery makes bounded, read-only installation observations.
// Observations are inventory, never native installation or execution proof.
package projectdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/governance"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const (
	DefaultDepth      = 6
	MaxDepth          = 12
	DefaultCandidates = 5000
	MaxCandidates     = 50000
	AutoDepth         = 4
	AutoCandidates    = 5000
	MaxAutoRoots      = 256
)

type Request struct {
	Homes                   installregistry.Homes
	Roots                   []string
	MaxDepth, MaxCandidates int
}
type Warning struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Discovery struct {
	Path             string                      `json:"path"`
	Surfaces         map[string][]string         `json:"surfaces"`
	Governance       *installregistry.Governance `json:"governance,omitempty"`
	Classification   string                      `json:"classification"`
	InputFingerprint string                      `json:"input_fingerprint"`
	pinned           *observation
}
type PlanResult struct {
	Roots               []string    `json:"roots"`
	Discoveries         []Discovery `json:"projects"`
	VisitedDirectories  int         `json:"visited_directories"`
	CandidateCount      int         `json:"candidate_count"`
	IgnoredForeignCount int         `json:"ignored_foreign_count"`
	GovernanceOnlyCount int         `json:"governance_only_count"`
	NeedsReviewCount    int         `json:"needs_review_count"`
	Warnings            []Warning   `json:"warnings"`
	ReadOnly            bool        `json:"read_only"`
}
type inputVersion struct {
	path          string
	info          fs.FileInfo
	contentDigest string
}
type observation struct {
	homes       installregistry.Homes
	root        fs.FileInfo
	ancestors   []inputVersion
	inputs      []inputVersion
	fingerprint string
	historical  *registryInput
}
type registryInput struct {
	home        fs.FileInfo
	file        fs.FileInfo
	fingerprint string
}

var skipNames = map[string]bool{}

func init() {
	for _, name := range []string{".agent-harness", ".cache", ".cargo", ".config", ".tenetora", ".git", ".gradle", ".idea", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".svn", ".tox", ".venv", ".local", ".npm", ".ssh", ".Trash", "Applications", "Library", "Movies", "Music", "Pictures", "Public", "build", "dist", "node_modules", "target", "venv", "AppData", "Application Data", "Local Settings", "ProgramData", "Program Files", "Program Files (x86)", "Windows", "$Recycle.Bin", "System Volume Information", "Recovery"} {
		skipNames[name] = true
	}
}

func normalHomes(h installregistry.Homes) (installregistry.Homes, error) {
	return installregistry.ResolveHomes(installregistry.Config{UserHome: h.UserHome, OSUserHome: h.OSUserHome, RuntimeHome: h.RuntimeHome, RegistryHome: h.RegistryHome})
}
func blockedHome(path string, h installregistry.Homes) bool {
	for _, home := range []string{h.RuntimeHome, h.RegistryHome, h.LegacyHome, filepath.Join(h.UserHome, ".tenetora")} {
		if path == home {
			return true
		}
	}
	return false
}

// Child eligibility is shared by enumeration and queueing. Excluded machine
// homes never enter the prospective directory count, regardless of basename.
func eligibleChildDirectory(path string, homes installregistry.Homes) bool {
	return !skipNames[filepath.Base(path)] && !blockedHome(path, homes)
}
func openSelected(path string) (*safeio.Store, *os.Root, fs.FileInfo, error) {
	path, err := installregistry.NormalizePath(path, "")
	if err != nil {
		return nil, nil, nil, err
	}
	store, err := governance.OpenProjectRoot(path)
	if err != nil {
		return nil, nil, nil, err
	}
	info, err := store.RootInfo()
	if err != nil {
		store.Close()
		return nil, nil, nil, err
	}
	root, err := os.OpenRoot(store.Path())
	if err != nil {
		store.Close()
		return nil, nil, nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		store.Close()
		return nil, nil, nil, errors.New("discovery root changed while opening")
	}
	return store, root, info, nil
}
func selectedStill(path string, info fs.FileInfo) error {
	store, err := governance.OpenProjectRoot(path)
	if err != nil {
		return errors.New("discovery root or ancestor changed")
	}
	defer store.Close()
	actual, err := store.RootInfo()
	if err != nil || !os.SameFile(info, actual) {
		return errors.New("discovery root identity changed")
	}
	return nil
}

// Plan enumerates everything before its caller is allowed to register anything.
// Limits count visited directories, not only successful project discoveries.
func Plan(ctx context.Context, request Request) (PlanResult, error) {
	result := PlanResult{Roots: []string{}, Discoveries: []Discovery{}, Warnings: []Warning{}, ReadOnly: true}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if request.MaxDepth < 0 || request.MaxDepth > MaxDepth || request.MaxCandidates < 1 || request.MaxCandidates > MaxCandidates {
		return result, errors.New("discovery depth or candidate bound is invalid")
	}
	homes, err := normalHomes(request.Homes)
	if err != nil {
		return result, err
	}
	if len(request.Roots) == 0 {
		return result, errors.New("at least one discovery root is required")
	}
	for _, raw := range request.Roots {
		root, err := installregistry.NormalizePath(raw, homes.UserHome)
		if err != nil {
			return result, err
		}
		if root == filepath.Dir(root) || blockedHome(root, homes) {
			return result, errors.New("machine or filesystem root cannot be a discovery root")
		}
		store, directory, _, err := openSelected(root)
		if err != nil {
			return result, errors.New("discovery root must be an existing ordinary directory")
		}
		directory.Close()
		store.Close()
		result.Roots = append(result.Roots, root)
	}
	slices.Sort(result.Roots)
	result.Roots = slices.Compact(result.Roots)
	type queued struct {
		path  string
		depth int
	}
	accepted := []fs.FileInfo{}
	candidateIdentities := []fs.FileInfo{}
	for _, selected := range result.Roots {
		pending := []queued{{selected, 0}}
		for len(pending) > 0 {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			item := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			result.VisitedDirectories++
			if result.VisitedDirectories > request.MaxCandidates {
				return result, fmt.Errorf("discovery exceeded candidate limit %d", request.MaxCandidates)
			}
			if _, err := installregistry.NormalizePath(item.path, homes.UserHome); err != nil {
				result.Warnings = append(result.Warnings, Warning{item.path, "directory-path-unsafe", "Directory path was not inspected because it is unsafe."})
				continue
			}
			store, directory, info, err := openSelected(item.path)
			if err != nil {
				result.Warnings = append(result.Warnings, Warning{item.path, "directory-unreadable", "Directory was not inspected because it is unavailable or redirected."})
				continue
			}
			if !installregistry.IsReservedProjectRoot(item.path, homes) {
				candidate := hasCandidate(store)
				if candidate {
					for _, prior := range candidateIdentities {
						if os.SameFile(prior, info) {
							candidate = false
							break
						}
					}
				}
				if candidate {
					candidateIdentities = append(candidateIdentities, info)
					result.CandidateCount++
					value, warnings, observeErr := observe(ctx, store, directory, info, homes)
					result.Warnings = append(result.Warnings, warnings...)
					if observeErr != nil {
						if ctx.Err() != nil {
							store.Close()
							directory.Close()
							return result, ctx.Err()
						}
						result.Warnings = append(result.Warnings, Warning{item.path, "project-uninspectable", "Project observation was incomplete; no registration was planned."})
					} else if len(value.Surfaces) == 0 && value.Governance == nil {
						result.IgnoredForeignCount++
					} else {
						duplicate := false
						for _, prior := range accepted {
							if os.SameFile(prior, info) {
								duplicate = true
								break
							}
						}
						if !duplicate {
							accepted = append(accepted, info)
							result.Discoveries = append(result.Discoveries, value)
							if len(value.Surfaces) == 0 {
								result.GovernanceOnlyCount++
							}
							if value.Governance != nil && value.Governance.State == "needs-review" {
								result.NeedsReviewCount++
							}
						}
					}
				}
			}
			if item.depth < request.MaxDepth {
				children, unreadable, readErr := children(ctx, directory, item.path, homes, request.MaxCandidates-result.VisitedDirectories+1)
				for _, name := range unreadable {
					result.Warnings = append(result.Warnings, Warning{filepath.Join(item.path, name), "directory-entry-unreadable", "Entry metadata was unavailable; other siblings remain eligible."})
				}
				if readErr != nil {
					if errors.Is(readErr, errCandidateLimit) {
						store.Close()
						directory.Close()
						return result, fmt.Errorf("discovery exceeded candidate limit %d", request.MaxCandidates)
					}
					if ctx.Err() != nil {
						store.Close()
						directory.Close()
						return result, ctx.Err()
					}
					result.Warnings = append(result.Warnings, Warning{item.path, "directory-list-unreadable", "Child directories were not fully inspected."})
				}
				for n := len(children) - 1; n >= 0; n-- {
					child := filepath.Join(item.path, children[n])
					if eligibleChildDirectory(child, homes) {
						pending = append(pending, queued{child, item.depth + 1})
					}
				}
			}
			store.Close()
			directory.Close()
			if err := selectedStill(item.path, info); err != nil {
				return result, err
			}
		}
	}
	slices.SortFunc(result.Discoveries, func(a, b Discovery) int { return strings.Compare(a.Path, b.Path) })
	return result, nil
}

var errCandidateLimit = errors.New("directory candidate limit")

func children(ctx context.Context, root *os.Root, parent string, homes installregistry.Homes, limit int) ([]string, []string, error) {
	file, err := root.Open(".")
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	result := []string{}
	unreadable := []string{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		entries, err := file.ReadDir(256)
		for _, entry := range entries {
			if !eligibleChildDirectory(filepath.Join(parent, entry.Name()), homes) || entry.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				continue
			}
			info, e := entry.Info()
			if e != nil {
				unreadable = append(unreadable, entry.Name())
				continue
			}
			if info.IsDir() && info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
				result = append(result, entry.Name())
				if len(result) > limit {
					return nil, nil, errCandidateLimit
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return result, unreadable, err
		}
	}
	slices.Sort(result)
	return result, unreadable, nil
}

func mapGovernance(value governance.Classification, canonical bool) *installregistry.Governance {
	if value.Status == "absent" || value.Status == "foreign" {
		return nil
	}
	result := &installregistry.Governance{State: "needs-review", Layout: ".harness", Classification: value.Status, SourceFingerprint: value.SourceFingerprint}
	if canonical {
		result.Layout = ".tenetora"
	}
	switch value.Status {
	case "canonical", "canonical-with-foreign", "canonical-with-preserved-legacy":
		result.State = "canonical"
		result.Layout = ".tenetora"
	case "legacy-owned":
		result.State = "legacy-owned"
		result.Layout = ".harness"
	}
	return result
}
func hasCandidate(store *safeio.Store) bool {
	for _, path := range append([]string{".tenetora", ".harness"}, candidateMarkers()...) {
		_, err := store.EntryKind(path)
		if !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}
func observe(ctx context.Context, store *safeio.Store, root *os.Root, info fs.FileInfo, homes installregistry.Homes) (Discovery, []Warning, error) {
	result := Discovery{Path: store.Path(), Surfaces: map[string][]string{}}
	warnings := []Warning{}
	surfaces, versions, warnings, err := detectAt(ctx, store, root)
	if err != nil {
		return result, warnings, err
	}
	result.Surfaces = surfaces
	historical, err := registryInputVersion(ctx, homes)
	if err != nil {
		return result, warnings, err
	}
	classification, err := governance.Classify(ctx, store.Path(), homes.RegistryHome)
	if err != nil {
		return result, warnings, err
	}
	afterHistorical, err := registryInputVersion(ctx, homes)
	if err != nil {
		return result, warnings, err
	}
	if !sameRegistryInput(historical, afterHistorical) {
		return result, warnings, errors.New("historical classifier input changed during observation")
	}
	_, canonicalErr := root.Lstat(".tenetora")
	result.Governance = mapGovernance(classification, !errors.Is(canonicalErr, fs.ErrNotExist))
	result.Classification = classification.Status
	for _, name := range []string{".tenetora", ".harness"} {
		inputs, e := governanceVersions(ctx, store, root, name)
		if e != nil {
			return result, warnings, e
		}
		versions = append(versions, inputs...)
	}
	ancestors, err := ancestorVersions(store.Path())
	if err != nil {
		return result, warnings, err
	}
	payload := struct {
		Surfaces map[string][]string
		Class    governance.Classification
	}{surfaces, classification}
	raw, _ := json.Marshal(payload)
	hash := sha256.New()
	hash.Write(raw)
	hash.Write([]byte(historical.fingerprint))
	for _, input := range versions {
		fmt.Fprintf(hash, "\n%s\x00", input.path)
		if input.info == nil {
			hash.Write([]byte("absent"))
			continue
		}
		fmt.Fprintf(hash, "%o", input.info.Mode())
		if !input.info.IsDir() {
			fmt.Fprintf(hash, ":%d:%d", input.info.Size(), input.info.ModTime().UnixNano())
		}
		hash.Write([]byte(input.contentDigest))
		if input.info.Mode().IsRegular() && input.path == ".tenetora/manifest.json" {
			content, e := store.ReadFileExpected(input.path, 1024*1024, input.info)
			if e == nil {
				hash.Write(content)
			} else {
				hash.Write([]byte("unreadable-manifest"))
				warnings = append(warnings, Warning{store.Path() + "/" + input.path, "governance-input-unreadable", "Manifest is unavailable or exceeds the original classifier bound."})
			}
		}
	}
	result.InputFingerprint = hex.EncodeToString(hash.Sum(nil))
	result.pinned = &observation{homes: homes, root: info, ancestors: ancestors, inputs: versions, fingerprint: result.InputFingerprint, historical: historical}
	if err := selectedStill(store.Path(), info); err != nil {
		return result, warnings, err
	}
	return result, warnings, nil
}

// Only the old file actually consumed by Classify is pinned. Creating an empty
// native registry home/state/go-v1 during a later registry transaction must not
// manufacture drift in this absent advisory input, or native ownership proof.
func registryInputVersion(ctx context.Context, homes installregistry.Homes) (*registryInput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := installregistry.NormalizePath(homes.RegistryHome, homes.UserHome)
	if err != nil {
		return nil, err
	}
	store, root, home, err := openSelected(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &registryInput{fingerprint: "absent"}, nil
	}
	if err != nil {
		return nil, err
	}
	defer store.Close()
	defer root.Close()
	file, err := store.OpenReadFile("state/installations.json", 1024*1024)
	if errors.Is(err, fs.ErrNotExist) {
		return &registryInput{fingerprint: "absent"}, nil
	}
	if err != nil {
		info, _ := root.Lstat("state/installations.json")
		return &registryInput{home: home, file: info, fingerprint: "unreadable"}, nil
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	raw, err := store.ReadFileExpected("state/installations.json", 1024*1024, info)
	if err != nil {
		return nil, err
	}
	if err := selectedStill(path, home); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &registryInput{home: home, file: info, fingerprint: fmt.Sprintf("%x:%o:%d:%d", sum, info.Mode(), info.Size(), info.ModTime().UnixNano())}, nil
}
func sameRegistryInput(a, b *registryInput) bool {
	if a == nil || b == nil || a.fingerprint != b.fingerprint || (a.file == nil) != (b.file == nil) || (a.home == nil) != (b.home == nil) {
		return false
	}
	return (a.file == nil || os.SameFile(a.file, b.file)) && (a.home == nil || os.SameFile(a.home, b.home))
}
func ancestorVersions(path string) ([]inputVersion, error) {
	result := []inputVersion{}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, errors.New("discovery ancestor changed")
		}
		result = append(result, inputVersion{path: current, info: info})
		if current == filepath.Dir(current) {
			break
		}
	}
	return result, nil
}
func governanceVersions(ctx context.Context, store *safeio.Store, root *os.Root, name string) ([]inputVersion, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return []inputVersion{{path: name}}, nil
	}
	if err != nil {
		return nil, err
	}
	result := []inputVersion{{path: name, info: info}}
	if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return result, nil
	}
	pending := []string{name}
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		directory, err := store.OpenDirectory(path)
		if err != nil {
			return nil, err
		}
		entries, err := directory.Open(".")
		if err != nil {
			directory.Close()
			return nil, err
		}
		for {
			batch, readErr := entries.ReadDir(256)
			for _, entry := range batch {
				relative := path + "/" + entry.Name()
				actual, e := directory.Lstat(entry.Name())
				if e != nil {
					entries.Close()
					directory.Close()
					return nil, e
				}
				result = append(result, inputVersion{path: relative, info: actual})
				if len(result) > 10000 {
					entries.Close()
					directory.Close()
					return nil, errors.New("governance input identity inventory exceeds original entry bound")
				}
				if actual.IsDir() && actual.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
					if name == ".tenetora" && path == name && (entry.Name() == ".cache" || entry.Name() == "tmp") {
						continue
					}
					if strings.Count(relative, "/") >= 64 {
						entries.Close()
						directory.Close()
						return nil, errors.New("governance input identity inventory exceeds original depth bound")
					}
					pending = append(pending, relative)
				}
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil {
				entries.Close()
				directory.Close()
				return nil, readErr
			}
		}
		entries.Close()
		directory.Close()
	}
	slices.SortFunc(result, func(a, b inputVersion) int { return strings.Compare(a.path, b.path) })
	return result, nil
}

// Revalidate accepts only this process's selected observation, never a JSON
// inventory copied from disk. Same bytes on a different inode are a new input.
func Revalidate(ctx context.Context, value Discovery) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if value.pinned == nil || value.InputFingerprint != value.pinned.fingerprint {
		return errors.New("discovery has no original input selection")
	}
	for _, ancestor := range value.pinned.ancestors {
		actual, err := os.Lstat(ancestor.path)
		if err != nil || actual.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !os.SameFile(ancestor.info, actual) {
			return errors.New("discovery ancestor identity changed")
		}
	}
	store, root, info, err := openSelected(value.Path)
	if err != nil {
		return err
	}
	defer store.Close()
	defer root.Close()
	if !os.SameFile(value.pinned.root, info) {
		return errors.New("discovery project identity changed")
	}
	fresh, _, err := observe(ctx, store, root, info, value.pinned.homes)
	if err != nil {
		return err
	}
	if fresh.InputFingerprint != value.pinned.fingerprint || len(fresh.pinned.inputs) != len(value.pinned.inputs) {
		return errors.New("discovery inputs or classification changed")
	}
	if !sameRegistryInput(value.pinned.historical, fresh.pinned.historical) {
		return errors.New("historical classifier input identity changed")
	}
	for index, old := range value.pinned.inputs {
		current := fresh.pinned.inputs[index]
		if old.path != current.path || (old.info == nil) != (current.info == nil) {
			return errors.New("discovery input set changed")
		}
		if old.info != nil && !os.SameFile(old.info, current.info) {
			return errors.New("discovery input identity changed")
		}
	}
	// Caller-visible registration facts must still be exactly the observed facts.
	oldJSON, _ := json.Marshal(struct {
		Path           string
		Surfaces       map[string][]string
		Governance     *installregistry.Governance
		Classification string
	}{value.Path, value.Surfaces, value.Governance, value.Classification})
	newJSON, _ := json.Marshal(struct {
		Path           string
		Surfaces       map[string][]string
		Governance     *installregistry.Governance
		Classification string
	}{fresh.Path, fresh.Surfaces, fresh.Governance, fresh.Classification})
	if string(oldJSON) != string(newJSON) {
		return errors.New("discovery registration facts were changed")
	}
	return nil
}

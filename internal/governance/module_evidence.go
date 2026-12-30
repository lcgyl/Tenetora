package governance

import (
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const modulesIndexPath = Canonical + "/state/modules/index.json"
const legacyUnitRegistry = Canonical + "/state/repository-units.json"
const maxEvidenceModules = 512
const maxModuleUnitHints = 128
const maxModuleIndexEntries = maxEvidenceModules + maxModuleUnitHints

// This projection contains inferred project facts, never execution authority.
type moduleEvidence struct {
	Version            int                `json:"version"`
	Module             string             `json:"module"`
	Display            string             `json:"display"`
	Slug               string             `json:"slug"`
	UpdatedAt          string             `json:"updated_at"`
	HashBasis          string             `json:"hash_basis"`
	Summary            Module             `json:"summary"`
	Technologies       []map[string]any   `json:"technologies"`
	TestFrameworks     []Framework        `json:"test_frameworks"`
	DependencyPolicies []DependencyPolicy `json:"dependency_version_policies"`
	SourceHashes       []SourceHash       `json:"source_hashes"`
	Directories        []Directory        `json:"directories"`
	Commands           []FactCommand      `json:"verification_commands"`
	RuleSources        []string           `json:"rule_sources"`
	Docs               []string           `json:"docs"`
	Risks              []FactIssue        `json:"risks"`
	Conflicts          []FactIssue        `json:"conflicts"`
}

type moduleIndexEntry struct {
	Module      string `json:"module"`
	Display     string `json:"display"`
	Slug        string `json:"slug"`
	Evidence    string `json:"evidence"`
	Sources     int    `json:"sources"`
	Commands    int    `json:"commands"`
	Kind        string `json:"kind,omitempty"`
	RepoRoot    string `json:"repo_root,omitempty"`
	GitlinkPath string `json:"gitlink_path,omitempty"`
}
type moduleIndex struct {
	Version   int                `json:"version"`
	UpdatedAt string             `json:"updated_at"`
	Modules   []moduleIndexEntry `json:"modules"`
}
type moduleUnitHint struct {
	Module, Evidence, RepoRoot, GitlinkPath string
}

// A fixed namespace and a name-derived suffix make slugs stable under module
// insertion, case folding and normalization collisions on all supported OSes.
// The root never aliases a literal directory named root. Python's dot slug is
// intentionally not reused because it is not a canonical relative directory.
func moduleSlug(name string) string {
	if name == "." {
		return "root"
	}
	var base strings.Builder
	for _, c := range strings.ToLower(name) {
		if base.Len() >= 40 {
			break
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			base.WriteRune(c)
		} else {
			base.WriteByte('-')
		}
	}
	label := strings.Trim(base.String(), ".-_")
	if label == "" {
		label = "module"
	}
	return "m-" + label + "-" + digest([]byte(name))[:16]
}

func moduleDisplay(name string) string {
	if name == "." {
		return "repository-root"
	}
	return name
}
func moduleSourceMatches(source, module string) bool {
	return source != "" && source != "unknown" && validReference(source) && moduleFromSource(source) == module
}
func moduleItems[T any](items []T, module string, source func(T) string) []T {
	result := []T{}
	for _, item := range items {
		if moduleSourceMatches(source(item), module) {
			result = append(result, item)
		}
	}
	return result
}
func modulePayload(e Evidence, summary Module, id string) moduleEvidence {
	name := summary.Name
	value := moduleEvidence{Version: 1, Module: name, Display: moduleDisplay(name), Slug: moduleSlug(name), UpdatedAt: id, HashBasis: e.HashBasis, Summary: summary}
	value.Technologies = moduleItems(e.Technologies, name, func(item map[string]any) string { source, _ := item["source"].(string); return source })
	value.TestFrameworks = moduleItems(e.TestFrameworks, name, func(item Framework) string { return item.Source })
	value.DependencyPolicies = moduleItems(e.DependencyPolicies, name, func(item DependencyPolicy) string { return item.Source })
	value.SourceHashes = moduleItems(e.SourceHashes, name, func(item SourceHash) string { return item.Source })
	value.Commands = moduleItems(e.Commands, name, func(item FactCommand) string { return item.Source })
	value.RuleSources = moduleItems(e.RuleSources, name, func(item string) string { return item })
	value.Docs = moduleItems(e.Docs, name, func(item string) string { return item })
	value.Risks = moduleItems(e.Risks, name, func(item FactIssue) string { return item.Source })
	value.Conflicts = moduleItems(e.Conflicts, name, func(item FactIssue) string { return item.Source })
	value.Directories = []Directory{}
	for _, item := range e.Directories {
		if validReference(item.Path) && strings.SplitN(item.Path, "/", 2)[0] == name {
			value.Directories = append(value.Directories, item)
		}
	}
	return value
}

func moduleEvidenceFiles(e Evidence, id string, hints []moduleUnitHint) ([]BaselineFile, error) {
	if len(e.Modules) > maxEvidenceModules || len(hints) > maxModuleUnitHints {
		return nil, errors.New("module evidence generation exceeds bound")
	}
	files := []BaselineFile{}
	index := moduleIndex{Version: 1, UpdatedAt: id, Modules: []moduleIndexEntry{}}
	seen := map[string]bool{}
	modules := slices.Clone(e.Modules)
	slices.SortFunc(modules, func(a, b Module) int { return strings.Compare(a.Name, b.Name) })
	for _, summary := range modules {
		name := summary.Name
		if name != "." && (!validReference(name) || strings.Contains(name, "/") || publicFact(name) != name) {
			return nil, errors.New("invalid module identity in project facts")
		}
		slug := moduleSlug(name)
		if seen[slug] {
			return nil, errors.New("duplicate or colliding module identity")
		}
		seen[slug] = true
		relative := Canonical + "/state/modules/" + slug + "/evidence.json"
		files = append(files, BaselineFile{relative, jsonDocument(modulePayload(e, summary, id)), 0600, false})
		index.Modules = append(index.Modules, moduleIndexEntry{Module: name, Display: moduleDisplay(name), Slug: slug, Evidence: relative, Sources: len(summary.Sources), Commands: len(summary.Commands)})
	}
	// Explicit child references are retained as hints only. They do not add a
	// child to extraction, generate child facts or register native verification.
	for _, hint := range hints {
		found := false
		for i := range index.Modules {
			entry := &index.Modules[i]
			if entry.Module == hint.Module {
				entry.Kind, entry.RepoRoot, entry.GitlinkPath, entry.Evidence = "repository-unit", hint.RepoRoot, hint.GitlinkPath, hint.Evidence
				found = true
				break
			}
		}
		if !found {
			index.Modules = append(index.Modules, moduleIndexEntry{Module: hint.Module, Display: moduleDisplay(hint.Module), Slug: moduleSlug(hint.Module), Kind: "repository-unit", RepoRoot: hint.RepoRoot, GitlinkPath: hint.GitlinkPath, Evidence: hint.Evidence})
		}
	}
	slices.SortFunc(index.Modules, func(a, b moduleIndexEntry) int { return strings.Compare(a.Module, b.Module) })
	files = append(files, BaselineFile{modulesIndexPath, jsonDocument(index), 0600, false})
	return files, nil
}

// Prefer the legacy explicit registry even when empty/invalid. Falling back
// after its deletion of an entry would resurrect stale module-index metadata.
// No referenced file or child repository is opened here.
func readModuleUnitHints(store *safeio.Store, inputs map[string]string) ([]moduleUnitHint, error) {
	var selected []byte
	registryPresent := false
	for _, relative := range []string{legacyUnitRegistry, modulesIndexPath} {
		raw, err := store.ReadFile(relative, strictjson.MaxBytes)
		if errors.Is(err, fs.ErrNotExist) {
			inputs[relative] = ""
			continue
		}
		if err != nil {
			return nil, err
		}
		inputs[relative] = digest(raw)
		if relative == legacyUnitRegistry {
			registryPresent, selected = true, raw
		} else if !registryPresent {
			selected = raw
		}
	}
	var document map[string]json.RawMessage
	result := []moduleUnitHint{}
	if len(selected) == 0 || strictjson.Decode(selected, &document) != nil || !exactInt(document, "version", 1) {
		return result, nil
	}
	key := "modules"
	if registryPresent {
		key = "units"
	}
	var entries []json.RawMessage
	if strictjson.Decode(document[key], &entries) != nil {
		return result, nil
	}
	if len(entries) > maxModuleIndexEntries {
		return nil, errors.New("module metadata exceeds bound")
	}
	seen := map[string]bool{}
	for _, raw := range entries {
		var entry moduleIndexEntry
		if json.Unmarshal(raw, &entry) != nil || entry.Kind != "repository-unit" || entry.Module == "." || !validReference(entry.Module) || strings.Contains(entry.Module, "/") || publicFact(entry.Module) != entry.Module {
			continue
		}
		safe := true
		for _, relative := range []string{entry.RepoRoot, entry.GitlinkPath, entry.Evidence} {
			if !validReference(relative) || strings.HasPrefix(relative, "~/") || publicFact(relative) != relative {
				safe = false
			}
		}
		if !safe {
			continue
		}
		if seen[entry.Module] {
			return nil, errors.New("conflicting repository-unit metadata identities")
		}
		seen[entry.Module] = true
		result = append(result, moduleUnitHint{entry.Module, entry.Evidence, entry.RepoRoot, entry.GitlinkPath})
		if len(result) > maxModuleUnitHints {
			return nil, errors.New("repository-unit metadata exceeds bound")
		}
	}
	return result, nil
}

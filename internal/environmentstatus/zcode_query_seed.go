package environmentstatus

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// This catalog describes one audited SDK's deterministic metadata. Asset
// bytes are always read from the original SDK selected by this invocation.
//
//go:embed zcode_query_seed_0184.json
var zcodeSeedCatalogRaw []byte

type zcodeSeedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type zcodeSeedPlugin struct {
	Name             string          `json:"name"`
	Version          string          `json:"version"`
	RootCandidates   []string        `json:"root_candidates"`
	RuntimeTopLevel  []string        `json:"runtime_top_level_paths"`
	RequiredPaths    []string        `json:"required_seed_paths"`
	Files            []zcodeSeedFile `json:"files"`
	Marker           string          `json:"marker"`
	RuntimeManifest  string          `json:"runtime_manifest"`
	MarketplaceEntry string          `json:"marketplace_entry"`
}

type zcodeSeedContract struct {
	Format     string            `json:"format"`
	SDKSHA256  string            `json:"sdk_sha256"`
	SDKSize    int64             `json:"sdk_size"`
	SDKVersion string            `json:"sdk_version"`
	Plugins    []zcodeSeedPlugin `json:"plugins"`
}

type zcodeSeedLaunch struct {
	node, entry string
	bases       []string
}

func (s *codexQuerySnapshot) zcodeColdCache(ctx context.Context, options Options, profile *codexQueryRoot, present bool, catalogRaw []byte) (bool, error) {
	cold := true
	if present {
		for _, name := range []string{zcodeOfficialCache, zcodeOfficialMarket} {
			version, err := profile.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
			if version != nil {
				if err := errors.Join(err, version.Close()); err != nil {
					return false, err
				}
				cold = false
				break
			}
			if !claudeQueryMissing(err) {
				return false, err
			}
			// Missing the whole marketplace also proves no original CDN partition
			// is being dropped. Its later appearance invalidates this query.
			profile.missing = append(profile.missing, name)
		}
	}
	var contract zcodeSeedContract
	if err := strictjson.DecodeBounded(catalogRaw, &contract, 1024*1024); err != nil {
		return false, err
	}
	if !cold {
		return false, s.zcodeWarmRuntimeManifests(ctx, options, profile, contract)
	}
	return s.zcodeSeed(ctx, options, contract)
}

// The same valid SDK cache may have been initialized by Electron or another
// Node executable. The SDK deterministically rewrites seven derived MCP
// manifests for its current executor. Project those before the producer;
// user configuration, registry and Go plugin principals remain immutable.
func (s *codexQuerySnapshot) zcodeWarmRuntimeManifests(ctx context.Context, options Options, profile *codexQueryRoot, contract zcodeSeedContract) error {
	launch, known, err := s.zcodeSeedLaunch(ctx, options, contract)
	if err != nil || !known {
		return err
	}
	projected := map[string][]byte{}
	for _, plugin := range contract.Plugins {
		if err := validateZCodeSeedPlugin(plugin); err != nil {
			return err
		}
		if err := s.zcodePrepareData(ctx, plugin.Name+"@zcode-plugins-official"); err != nil {
			return err
		}
		if plugin.RuntimeManifest == "" {
			continue
		}
		cache := zcodeOfficialCache + "/" + plugin.Name + "/" + plugin.Version
		current, err := s.zcodeCurrentCache(ctx, profile, cache, plugin)
		if err != nil {
			return err
		}
		if !current {
			continue
		}
		assets, err := s.zcodeSeedPackage(ctx, launch, plugin)
		if err != nil {
			return err
		}
		if assets == nil {
			continue
		}
		if err := zcodeSeedInventory(ctx, assets, plugin); err != nil {
			if errors.Is(err, safeio.ErrChanged) && !safeio.HasGateCompletionFailure(err) {
				continue
			}
			return err
		}
		for _, file := range plugin.Files {
			if file.Path != ".zcode-plugin/plugin.json" {
				continue
			}
			if _, err := s.zcodeSeedInput(ctx, assets, file.Path, file.SHA256, file.Size+1, false); err != nil {
				if errors.Is(err, safeio.ErrChanged) && !safeio.HasGateCompletionFailure(err) {
					break
				}
				return err
			}
			raw, err := s.zcodeSeedTemplate(plugin.RuntimeManifest, launch)
			if err != nil {
				return err
			}
			projected[".zcode/"+cache+"/.zcode-plugin/plugin.json"] = raw
			break
		}
	}
	previous := s.projectInput
	s.projectInput = func(name string, raw []byte) ([]byte, error) {
		if value, ok := projected[name]; ok {
			return value, nil
		}
		if previous != nil {
			return previous(name, raw)
		}
		return raw, nil
	}
	return nil
}

// Mirror mVn/OLt's current-cache test for these seven filesystem definitions;
// none has buildIdentityPath. A stale/partial cache keeps the existing strict
// SDK-repair refusal instead of being converted into confirmed user state.
func (s *codexQuerySnapshot) zcodeCurrentCache(ctx context.Context, root *codexQueryRoot, cache string, plugin zcodeSeedPlugin) (bool, error) {
	read := func(path string) ([]byte, error) {
		raw, err := s.zcodeSeedInput(ctx, root, path, "", codexQueryMaxBytes, false)
		if claudeQueryMissing(err) {
			root.missing = append(root.missing, path)
			return nil, nil
		}
		return raw, err
	}
	marker, err := read(cache + "/.zcode-plugin-seed.json")
	if err != nil {
		return false, err
	}
	var fields map[string]json.RawMessage
	if marker == nil || json.Unmarshal(marker, &fields) != nil || stringField(fields, "pluginVersion") != plugin.Version {
		return false, nil
	}
	if _, present := fields["buildIdentity"]; present {
		return false, nil
	}
	manifest, err := read(cache + "/.zcode-plugin/plugin.json")
	if err != nil {
		return false, err
	}
	fields = nil
	if manifest == nil || json.Unmarshal(manifest, &fields) != nil || stringField(fields, "name") != plugin.Name {
		return false, nil
	}
	for _, path := range plugin.RequiredPaths {
		if !fs.ValidPath(path) || strings.Contains(path, "\\") {
			return false, safeio.ErrChanged
		}
		name := cache + "/" + path
		meta, err := root.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
		if claudeQueryMissing(err) {
			root.missing = append(root.missing, name)
			return false, nil
		}
		if err != nil {
			return false, err
		}
		root.metadata = append(root.metadata, codexQueryMetadata{path: name, version: meta})
	}
	return true, nil
}

func (s *codexQuerySnapshot) zcodeSeedLaunch(ctx context.Context, options Options, contract zcodeSeedContract) (zcodeSeedLaunch, bool, error) {
	if contract.Format != "tenetora-zcode-seed-contract-v1" || contract.SDKSize <= 0 || contract.SDKSize > codexQueryMaxBytes || len(contract.Plugins) == 0 || len(contract.Plugins) > 32 {
		return zcodeSeedLaunch{}, false, safeio.ErrChanged
	}
	if runtime.GOOS == "windows" {
		// A CMD/PE launcher cannot establish the POSIX exec relation below.
		// Keep the existing SDK query until its real source form is evidenced.
		return zcodeSeedLaunch{}, false, nil
	}
	// Literal launchers have no execArgv. A preload/runtime flag cannot be
	// silently treated as that same launch contract.
	if SDKEnvironmentValue(options.Environment, "NODE_OPTIONS") != "" {
		return zcodeSeedLaunch{}, false, nil
	}
	selected := executable("zcode", options.Environment)
	if selected == "" {
		return zcodeSeedLaunch{}, false, nil
	}
	root, name, err := s.zcodeSeedSource(ctx, selected)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	meta, err := root.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	root.metadata = append(root.metadata, codexQueryMetadata{path: name, version: meta})
	facts, err := meta.Facts()
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	if facts.Kind != "file" || facts.Size > 64*1024 {
		return zcodeSeedLaunch{}, false, nil // binary/SEA or a different launcher; preserve existing behavior
	}
	raw, err := s.zcodeSeedInput(ctx, root, name, "", 64*1024, false)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	node, entry, literal := zcodeLiteralLauncher(raw)
	if !literal {
		return zcodeSeedLaunch{}, false, nil
	}
	sdkRoot, sdkName, err := s.zcodeSeedSource(ctx, entry)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	sdkMeta, err := sdkRoot.store.SelectMetadata(ctx, sdkName, safeio.MetadataObserve)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	sdkRoot.metadata = append(sdkRoot.metadata, codexQueryMetadata{path: sdkName, version: sdkMeta})
	sdkFacts, err := sdkMeta.Facts()
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	if sdkFacts.Kind != "file" || sdkFacts.Size != contract.SDKSize {
		return zcodeSeedLaunch{}, false, nil
	}
	sdkRaw, err := s.zcodeSeedInput(ctx, sdkRoot, sdkName, "", contract.SDKSize, false)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	if digest(sdkRaw) != contract.SDKSHA256 {
		return zcodeSeedLaunch{}, false, nil // a version string alone never selects assets
	}
	nodeRoot, nodeName, err := s.zcodeSeedSource(ctx, node)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	nodeVersion, err := nodeRoot.store.SelectMetadata(ctx, nodeName, safeio.MetadataObserve)
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	nodeRoot.metadata = append(nodeRoot.metadata, codexQueryMetadata{path: nodeName, version: nodeVersion})
	nodeFacts, err := nodeVersion.Facts()
	if err != nil || nodeFacts.Kind != "file" {
		return zcodeSeedLaunch{}, false, errors.Join(safeio.ErrChanged, err)
	}
	launch := zcodeSeedLaunch{node: filepath.Join(nodeRoot.store.Path(), nodeName), entry: filepath.Clean(entry)}
	launch.bases = []string{filepath.Dir(entry)}
	if canonical := sdkRoot.store.Path(); canonical != launch.bases[0] {
		launch.bases = append(launch.bases, canonical)
	}
	// probe uses options.Root as the actual child cwd. Match BVe's final
	// base as well; the same first-manifest and original-input proofs apply.
	working := options.Root
	if working == "" {
		working, err = os.Getwd()
		if err != nil {
			return zcodeSeedLaunch{}, false, err
		}
	}
	canonicalWorking, err := installregistry.NormalizePath(working, "")
	if err != nil {
		return zcodeSeedLaunch{}, false, err
	}
	s.aliases = append(s.aliases, codexQueryPath{original: working, temporary: canonicalWorking})
	duplicate := false
	for _, base := range launch.bases {
		duplicate = duplicate || base == canonicalWorking
	}
	if !duplicate {
		launch.bases = append(launch.bases, canonicalWorking)
	}
	return launch, true, nil
}

func (s *codexQuerySnapshot) zcodeSeed(ctx context.Context, options Options, contract zcodeSeedContract) (bool, error) {
	launch, known, err := s.zcodeSeedLaunch(ctx, options, contract)
	if err != nil || !known {
		return false, err
	}
	var entries [][]byte
	for _, plugin := range contract.Plugins {
		if err := validateZCodeSeedPlugin(plugin); err != nil {
			return false, err
		}
		assets, err := s.zcodeSeedPackage(ctx, launch, plugin)
		if err != nil {
			return false, err
		}
		if assets == nil {
			continue
		}
		if err := zcodeSeedInventory(ctx, assets, plugin); err != nil {
			return false, err
		}
		for _, file := range plugin.Files {
			raw, err := s.zcodeSeedInput(ctx, assets, file.Path, file.SHA256, file.Size+1, true)
			if err != nil || int64(len(raw)) != file.Size {
				return false, errors.Join(safeio.ErrChanged, err)
			}
			if file.Path == ".zcode-plugin/plugin.json" && plugin.RuntimeManifest != "" {
				raw, err = s.zcodeSeedTemplate(plugin.RuntimeManifest, launch)
				if err != nil {
					return false, err
				}
			}
			if err := s.write(ctx, ".zcode/"+zcodeOfficialCache+"/"+plugin.Name+"/"+plugin.Version+"/"+file.Path, raw); err != nil {
				return false, err
			}
		}
		marker, err := s.zcodeSeedTemplate(plugin.Marker, launch)
		if err != nil {
			return false, err
		}
		if err := s.write(ctx, ".zcode/"+zcodeOfficialCache+"/"+plugin.Name+"/"+plugin.Version+"/.zcode-plugin-seed.json", marker); err != nil {
			return false, err
		}
		if err := s.zcodePrepareData(ctx, plugin.Name+"@zcode-plugins-official"); err != nil {
			return false, err
		}
		row, err := s.zcodeSeedTemplate(plugin.MarketplaceEntry, launch)
		if err != nil {
			return false, err
		}
		entries = append(entries, row)
	}
	if len(entries) == 0 {
		return false, nil
	}
	manifest := append([]byte(`{"name":"zcode-plugins-official","plugins":[`), bytes.Join(entries, []byte(","))...)
	manifest = append(manifest, []byte(`],"version":1}`)...)
	for _, output := range []struct {
		name string
		raw  []byte
	}{
		{"marketplace.json", manifest},
		{"bundled-marketplace.json", append(append([]byte(`{"manifest":`), manifest...), []byte(`,"version":1}`)...)},
	} {
		var formatted bytes.Buffer
		if err := json.Indent(&formatted, output.raw, "", "  "); err != nil {
			return false, err
		}
		if err := s.write(ctx, ".zcode/"+zcodeOfficialMarket+"/"+output.name, append(formatted.Bytes(), '\n')); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (s *codexQuerySnapshot) zcodeSeedSource(ctx context.Context, path string) (*codexQueryRoot, string, error) {
	canonical, err := installregistry.NormalizePath(path, "")
	if err != nil {
		return nil, "", err
	}
	root, err := selectCodexQueryRoot(ctx, filepath.Dir(canonical))
	if err != nil {
		return nil, "", err
	}
	s.roots = append(s.roots, root)
	s.aliases = append(s.aliases, codexQueryPath{original: path, temporary: canonical})
	return root, filepath.Base(canonical), nil
}

func (s *codexQuerySnapshot) zcodeSeedInput(ctx context.Context, root *codexQueryRoot, name, expected string, limit int64, copiedAsset bool) ([]byte, error) {
	limit = min(limit, codexQueryMaxBytes)
	if copiedAsset {
		if s.fileCount >= codexQueryMaxFiles {
			return nil, safeio.ErrChanged
		}
		limit = min(limit, int64(zcodeQueryMaxBytes)-s.byteCount)
	}
	raw, version, err := root.store.SelectInput(ctx, name, limit, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	// These immutable asset witnesses need their digest/handle, not a second
	// copy of every asset's contents held in the query's memory.
	root.files = append(root.files, codexQueryFile{path: name, version: version})
	if copiedAsset {
		s.fileCount++
		s.byteCount += int64(len(raw))
	}
	if expected != "" && digest(raw) != expected {
		return nil, safeio.ErrChanged
	}
	return raw, nil
}

func (s *codexQuerySnapshot) zcodeSeedPackage(ctx context.Context, launch zcodeSeedLaunch, plugin zcodeSeedPlugin) (*codexQueryRoot, error) {
	for _, base := range launch.bases {
		for _, candidate := range plugin.RootCandidates {
			selected := filepath.Join(base, filepath.FromSlash(candidate))
			path, err := installregistry.NormalizePath(selected, "")
			if err != nil {
				return nil, err
			}
			root, present, err := selectCodexQueryProfile(ctx, path)
			if root != nil {
				s.roots = append(s.roots, root)
				s.aliases = append(s.aliases, codexQueryPath{original: selected, temporary: path})
			}
			if err != nil {
				return nil, err
			}
			if !present {
				continue
			}
			meta, err := root.store.SelectMetadata(ctx, ".zcode-plugin/plugin.json", safeio.MetadataObserve)
			if claudeQueryMissing(err) {
				root.missing = append(root.missing, ".zcode-plugin/plugin.json")
				continue
			}
			if err != nil {
				return nil, err
			}
			root.metadata = append(root.metadata, codexQueryMetadata{path: ".zcode-plugin/plugin.json", version: meta})
			// The SDK chooses the first existing manifest. Asset mismatch must
			// not search another package and silently substitute its contents.
			return root, nil
		}
	}
	return nil, nil
}

func (s *codexQuerySnapshot) zcodeSeedTemplate(raw string, launch zcodeSeedLaunch) ([]byte, error) {
	return zcodeMapJSONStrings([]byte(raw), func(value string) (string, bool) {
		switch value {
		case "@TENETORA_NODE@":
			return launch.node, true
		case "@TENETORA_SDK_ENTRY@":
			return launch.entry, true
		}
		if relative, ok := strings.CutPrefix(value, "@TENETORA_CACHE@/"); ok {
			return filepath.Join(s.queryHome, filepath.FromSlash(zcodeOfficialCache), filepath.FromSlash(relative)), true
		}
		return value, false
	})
}

func validateZCodeSeedPlugin(plugin zcodeSeedPlugin) error {
	if plugin.Name == "" || plugin.Version == "" || strings.ContainsAny(plugin.Name+plugin.Version, "/\\@:") || plugin.Name == "." || plugin.Name == ".." || plugin.Version == "." || plugin.Version == ".." || len(plugin.Files) == 0 || len(plugin.Files) > codexQueryMaxFiles {
		return safeio.ErrChanged
	}
	manifest := false
	for _, file := range plugin.Files {
		if !fs.ValidPath(file.Path) || strings.Contains(file.Path, "\\") || file.Size < 0 || file.Size >= codexQueryMaxBytes || len(file.SHA256) != 64 {
			return safeio.ErrChanged
		}
		manifest = manifest || file.Path == ".zcode-plugin/plugin.json"
	}
	if !manifest || len(plugin.RootCandidates) == 0 || len(plugin.RootCandidates) > 4 {
		return safeio.ErrChanged
	}
	return nil
}

// Observe the same file set the pinned SDK would seed. A new included file
// must not be silently omitted while a current-marker makes the SDK skip it.
// Ignored distribution files stay outside the copied set; visited directory
// names/identities are retained so changes during this query are still fenced.
func zcodeSeedInventory(ctx context.Context, root *codexQueryRoot, plugin zcodeSeedPlugin) error {
	allowed := map[string]bool{}
	for _, name := range []string{".mcp.json", ".zcode-plugin", "README.md", "agents", "commands", "dist", "docs", "hooks", "output-styles", "package.json", "scripts", "skills", "templates"} {
		allowed[name] = true
	}
	for _, name := range plugin.RuntimeTopLevel {
		if !fs.ValidPath(name) || strings.ContainsAny(name, "/\\") {
			return safeio.ErrChanged
		}
		allowed[name] = true
	}
	expected, seen := map[string]bool{}, map[string]bool{}
	for _, file := range plugin.Files {
		expected[file.Path] = true
	}
	var walk func(string, int) error
	walk = func(name string, depth int) error {
		if depth > 32 {
			return safeio.ErrChanged
		}
		meta, err := root.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		var entries []fs.DirEntry
		if name == "." {
			entries, err = root.store.ReadRootDirBounded(ctx, codexQueryMaxFiles)
		} else {
			entries, err = root.store.ReadDirBounded(ctx, name, codexQueryMaxFiles)
		}
		if err != nil {
			return errors.Join(err, meta.Close())
		}
		root.directories = append(root.directories, codexQueryDirectory{path: name, version: meta, names: directoryNames(entries)})
		for _, entry := range entries {
			leaf := entry.Name()
			if depth == 0 && !allowed[leaf] || leaf == ".DS_Store" || strings.HasSuffix(leaf, ".pyc") {
				continue
			}
			path := leaf
			if name != "." {
				path = name + "/" + leaf
			}
			if entry.IsDir() {
				if leaf == ".turbo" || leaf == "coverage" || leaf == ".venv" || leaf == "__pycache__" || leaf == "node_modules" && !(depth == 0 && allowed[leaf]) {
					continue
				}
				if err := walk(path, depth+1); err != nil {
					return err
				}
			} else if entry.Type().IsRegular() {
				if !expected[path] {
					return safeio.ErrChanged
				}
				seen[path] = true
			}
		}
		return ctx.Err()
	}
	if err := walk(".", 0); err != nil {
		return err
	}
	if len(seen) != len(expected) {
		return safeio.ErrChanged
	}
	return nil
}

// Only two-line sh launchers with literal words and the final "$@" forwarder
// establish this source relation. This is not a general shell interpreter.
func zcodeLiteralLauncher(raw []byte) (node, entry string, ok bool) {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || lines[0] != "#!/bin/sh" || !strings.HasPrefix(lines[1], "exec ") || !strings.HasSuffix(lines[1], ` "$@"`) {
		return "", "", false
	}
	line := strings.TrimSuffix(strings.TrimPrefix(lines[1], "exec "), ` "$@"`)
	var words []string
	for i := 0; i < len(line); {
		if line[i] == ' ' || line[i] == '\t' {
			i++
			continue
		}
		var word strings.Builder
		var quote byte
		for i < len(line) {
			c := line[i]
			if quote == '\'' {
				if c == '\'' {
					quote = 0
				} else {
					word.WriteByte(c)
				}
				i++
				continue
			}
			if c == '\\' {
				if i+1 >= len(line) || quote == '"' && !strings.ContainsRune("\\\"$`", rune(line[i+1])) {
					return "", "", false
				}
				i++
				word.WriteByte(line[i])
				i++
				continue
			}
			if quote == '"' {
				if c == '"' {
					quote = 0
				} else if c == '$' || c == '`' {
					return "", "", false
				} else {
					word.WriteByte(c)
				}
				i++
				continue
			}
			if c == ' ' || c == '\t' {
				break
			}
			if c == '\'' || c == '"' {
				quote = c
				i++
				continue
			}
			if strings.ContainsRune("$`;|&()<>*?[]{}~\r\n\x00", rune(c)) {
				return "", "", false
			}
			word.WriteByte(c)
			i++
		}
		if quote != 0 || word.Len() == 0 {
			return "", "", false
		}
		words = append(words, word.String())
	}
	if len(words) != 2 || !filepath.IsAbs(words[0]) || !filepath.IsAbs(words[1]) || !strings.HasSuffix(words[1], ".cjs") {
		return "", "", false
	}
	return words[0], words[1], true
}

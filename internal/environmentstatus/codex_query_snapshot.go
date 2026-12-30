package environmentstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

const codexQueryMaxFiles = 4096
const codexQueryMaxBytes = 64 * 1024 * 1024

type codexQueryFile struct {
	path, destination string
	raw               []byte
	version           *safeio.InputVersion
}

type codexQueryDirectory struct {
	path    string
	version *safeio.MetadataVersion
	names   []string
}

type codexQueryMetadata struct {
	path    string
	version *safeio.MetadataVersion
}

// Each root is selected once. Missing inputs remain absence observations;
// they are not replaced with newly read data after the SDK has run.
type codexQueryRoot struct {
	store        *safeio.Store
	root         *safeio.MetadataVersion
	files        []codexQueryFile
	directories  []codexQueryDirectory
	missing      []string
	cacheAliases []codexCacheAliasInput
	metadata     []codexQueryMetadata
}

func (r *codexQueryRoot) close() {
	for _, value := range r.metadata {
		_ = value.version.Close()
	}
	for _, a := range r.cacheAliases {
		_ = a.link.Close()
		_ = a.target.Close()
	}

	for _, f := range r.files {
		if f.version != nil {
			_ = f.version.Close()
		}
	}
	for _, d := range r.directories {
		_ = d.version.Close()
	}
	if r.root != nil {
		_ = r.root.Close()
	}
	if r.store != nil {
		_ = r.store.Close()
	}
}

func selectCodexQueryRoot(ctx context.Context, path string) (*codexQueryRoot, error) {
	store, err := safeio.Open(path)
	if err != nil {
		return nil, err
	}
	r := &codexQueryRoot{store: store}
	r.root, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *codexQueryRoot) file(ctx context.Context, path, destination string, limit int64) ([]byte, error) {
	raw, version, err := r.store.SelectInput(ctx, path, limit, safeio.InputAuthored)
	if claudeQueryMissing(err) {
		r.missing = append(r.missing, path)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.files = append(r.files, codexQueryFile{path: path, destination: destination, raw: raw, version: version})
	return raw, nil
}

func directoryNames(entries []fs.DirEntry) []string {
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		result = append(result, entry.Name())
	}
	sort.Strings(result)
	return result
}

func (r *codexQueryRoot) check(ctx context.Context) error {
	for _, value := range r.metadata {
		if err := value.version.Check(ctx, r.store, value.path); err != nil {
			return err
		}
	}
	if err := r.checkCacheAliases(ctx); err != nil {
		return err
	}

	if err := r.root.CheckDirectory(ctx, r.store, "."); err != nil {
		return err
	}
	for _, f := range r.files {
		if err := f.version.Check(ctx, r.store, f.path); err != nil {
			return err
		}
	}
	for _, d := range r.directories {
		if err := d.version.CheckDirectory(ctx, r.store, d.path); err != nil {
			return err
		}
		var entries []fs.DirEntry
		var err error
		if d.path == "." {
			entries, err = r.store.ReadRootDirBounded(ctx, codexQueryMaxFiles)
		} else {
			entries, err = r.store.ReadDirBounded(ctx, d.path, codexQueryMaxFiles)
		}
		if err != nil || !slices.Equal(directoryNames(entries), d.names) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	for _, path := range r.missing {
		value, err := r.store.SelectMetadata(ctx, path, safeio.MetadataObserve)
		if value != nil {
			_ = value.Close()
		}
		if !claudeQueryMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	if err := r.checkCacheAliases(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

type codexQueryPath struct{ original, temporary string }

type codexQuerySnapshot struct {
	releaseMu      sync.Mutex
	released       bool
	releaseErr     error
	copiedMu       sync.Mutex
	copiedClosed   bool
	copiedCloseErr error
	temp           *claudeQueryTemp
	roots          []*codexQueryRoot
	home           string
	queryHome      string
	config         []byte
	paths          []codexQueryPath
	aliases        []codexQueryPath
	copied         []codexQueryFile
	copiedDirs     []codexQueryDirectory
	copiedMissing  []string
	fileCount      int
	byteCount      int64
	projectMarket  bool
	inputByteLimit int64
	projectInput   func(string, []byte) ([]byte, error)
}

func (s *codexQuerySnapshot) close() {
	for _, r := range s.roots {
		r.close()
	}
}

func (s *codexQuerySnapshot) closeCopied() (result error) {
	s.copiedMu.Lock()
	defer s.copiedMu.Unlock()
	if s.copiedClosed {
		return s.copiedCloseErr
	}
	s.copiedClosed = true
	defer func() { s.copiedCloseErr = result }()
	for _, f := range s.copied {
		result = errors.Join(result, f.version.Close())
	}
	for _, d := range s.copiedDirs {
		result = errors.Join(result, d.version.Close())
	}
	return result
}

// releaseQueryTemp preserves the namespace when a copied principal lease
// cannot be confirmed closed. A metadata drift alone remains ordinary
// unavailable; it is not a reason to erase or upgrade closure facts.
func (s *codexQuerySnapshot) releaseQueryTemp(closeCopied func() error) (returned error) {
	s.releaseMu.Lock()
	defer s.releaseMu.Unlock()
	if s.released {
		return s.releaseErr
	}
	defer func() { s.released = true; s.releaseErr = returned }()
	if err := closeCopied(); err != nil {
		var releaseErr error
		if s.temp != nil {
			releaseErr = s.temp.close()
		}
		scene := ""
		if s.temp != nil {
			scene = s.temp.path
		}
		return &sdkQueryCleanupFailure{cause: errors.Join(err, releaseErr), scene: scene}
	}
	if s.temp != nil {
		if err := s.temp.acceptDeclaredOutputs(context.Background()); err != nil {
			return &sdkQueryCleanupFailure{cause: errors.Join(err, s.temp.close()), scene: s.temp.path}
		}
		return s.temp.cleanup()
	}
	return nil
}

func (s *codexQuerySnapshot) checkOriginal(ctx context.Context) error {
	for _, alias := range s.aliases {
		path, err := installregistry.NormalizePath(alias.original, "")
		if err != nil || path != alias.temporary {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	for _, r := range s.roots {
		if err := r.check(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *codexQuerySnapshot) checkCopied(ctx context.Context) error {
	if err := s.temp.check(ctx); err != nil {
		return err
	}
	for _, f := range s.copied {
		if err := f.version.Check(ctx, s.temp.store, f.path); err != nil {
			return err
		}
	}
	for _, path := range s.copiedMissing {
		value, err := s.temp.store.SelectMetadata(ctx, path, safeio.MetadataObserve)
		if value != nil {
			_ = value.Close()
		}
		if !claudeQueryMissing(err) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	for _, d := range s.copiedDirs {
		if err := d.version.CheckDirectory(ctx, s.temp.store, d.path); err != nil {
			return err
		}
		entries, err := s.temp.store.ReadDirBounded(ctx, d.path, codexQueryMaxFiles)
		if err != nil || !slices.Equal(directoryNames(entries), d.names) {
			return errors.Join(safeio.ErrChanged, err)
		}
	}
	return nil
}

func (s *codexQuerySnapshot) protectCopiedNamespace(ctx context.Context) error {
	if err := s.checkCopied(ctx); err != nil {
		return err
	}
	// The app-server requires a local state runtime even for metadata-only
	// RPCs. Its data is never copied into user state or treated as evidence.
	// Precreate its exact SQLite objects so all changes retain creator IDs;
	// the SDK cannot create arbitrary files in the protected namespace.
	for _, base := range []string{"state_5.sqlite", "logs_1.sqlite", "logs_2.sqlite", "goals_1.sqlite", "memories_1.sqlite", "queue_1.sqlite", "thread_history_1.sqlite"} {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			name := base + suffix
			var raw []byte
			if suffix == "" {
				raw = codexPrivateEmptyDatabase()
			}
			if err := s.temp.lease.PrepareSandboxOutput(ctx, name, raw, 0600); err != nil {
				return err
			}
			s.temp.processes.declaredOutputs = append(s.temp.processes.declaredOutputs, name)
		}
	}
	if err := s.temp.lease.ProtectDirectories(ctx); err != nil {
		return err
	}
	for index := range s.copiedDirs {
		d := &s.copiedDirs[index]
		before, err := d.version.Facts()
		if err != nil {
			return err
		}
		sealed, err := s.temp.store.SelectMetadata(ctx, d.path, safeio.MetadataObserve)
		if err != nil {
			return err
		}
		after, err := sealed.Facts()
		if err != nil || before.NativeID != after.NativeID || after.Kind != "directory" {
			return errors.Join(safeio.ErrChanged, err, sealed.Close())
		}
		if err := d.version.Close(); err != nil {
			sealed.Close()
			return err
		}
		d.version = sealed
	}
	return s.checkCopied(ctx)
}

func (s *codexQuerySnapshot) write(ctx context.Context, name string, raw []byte) error {
	if err := s.temp.check(ctx); err != nil {
		return err
	}
	if s.projectInput != nil {
		var err error
		raw, err = s.projectInput(name, raw)
		if err != nil {
			return err
		}
	}
	version, err := s.temp.lease.CopyInput(ctx, name, raw, codexQueryMaxBytes)
	if err != nil {
		return err
	}
	s.copied = append(s.copied, codexQueryFile{path: name, version: version})
	return nil
}

func (s *codexQuerySnapshot) tree(ctx context.Context, r *codexQueryRoot, source, destination string, depth int, gitControl bool) error {
	return s.copyTree(ctx, r, source, destination, depth, gitControl, "")
}

func (s *codexQuerySnapshot) copyTree(ctx context.Context, r *codexQueryRoot, source, destination string, depth int, gitControl bool, cacheRoot string) error {
	if depth > 32 || s.fileCount >= codexQueryMaxFiles {
		return safeio.ErrChanged
	}
	meta, err := r.store.SelectMetadata(ctx, source, safeio.MetadataObserve)
	if claudeQueryMissing(err) {
		r.missing = append(r.missing, source)
		s.copiedMissing = append(s.copiedMissing, destination)
		return nil
	}
	if err != nil {
		if cacheRoot != "" && errors.Is(err, safeio.ErrChanged) && !safeio.HasGateCompletionFailure(err) {
			return s.copyCacheAlias(ctx, r, cacheRoot, source, destination, depth, gitControl)
		}
		return err
	}
	facts, err := meta.Facts()
	if err != nil {
		_ = meta.Close()
		return err
	}
	if facts.Kind != "directory" {
		_ = meta.Close()
		if facts.Kind != "file" {
			return safeio.ErrChanged
		}
		before := len(r.files)
		limit := int64(codexQueryMaxBytes)
		if s.inputByteLimit != 0 {
			limit = s.inputByteLimit
		}
		// The aggregate ZCode cache budget may be larger; each authored input
		// still obeys SafeIO's original 64 MiB maximum.
		raw, err := r.file(ctx, source, destination, min(codexQueryMaxBytes, limit-s.byteCount))
		if err != nil || len(r.files) != before+1 {
			return errors.Join(safeio.ErrChanged, err)
		}
		if filepath.Base(source) == ".git" {
			return safeio.ErrChanged // a gitdir indirection is not a private copy
		}
		if strings.HasSuffix(source, "/.git/commondir") || strings.HasSuffix(source, "/.git/objects/info/alternates") {
			if len(bytes.TrimSpace(raw)) != 0 {
				return safeio.ErrChanged
			}
		}
		if strings.HasSuffix(source, "/.git/config") || source == ".git/config" {
			root := filepath.Join(r.store.Path(), filepath.FromSlash(strings.TrimSuffix(source, ".git/config")))
			if !codexGitConfigStaysPrivate(raw, root) {
				return safeio.ErrChanged
			}
		}
		s.byteCount += int64(len(raw))
		s.fileCount++
		return s.write(ctx, destination, raw)
	}
	entries, err := r.store.ReadDirBounded(ctx, source, codexQueryMaxFiles-s.fileCount)
	if err != nil {
		_ = meta.Close()
		return err
	}
	r.directories = append(r.directories, codexQueryDirectory{path: source, version: meta, names: directoryNames(entries)})
	if err := s.temp.store.EnsureDirectory(ctx, destination); err != nil {
		return err
	}
	selected, err := s.temp.store.SelectMetadata(ctx, destination, safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	names := directoryNames(entries)
	if !gitControl {
		names = slices.DeleteFunc(names, func(name string) bool { return name == ".git" })
	}
	s.copiedDirs = append(s.copiedDirs, codexQueryDirectory{path: destination, version: selected, names: names})
	for _, entry := range entries {
		if !gitControl && entry.Name() == ".git" {
			continue
		}
		if err := s.copyTree(ctx, r, filepath.ToSlash(filepath.Join(source, entry.Name())), filepath.ToSlash(filepath.Join(destination, entry.Name())), depth+1, gitControl, cacheRoot); err != nil {
			return err
		}
	}
	return nil
}

// The SDK needs these configuration namespaces to interpret the same hook
// declarations and opaque trust values. Provider credentials and unrelated
// startup storage/identity settings are not metadata inputs.
func codexQueryConfig(raw []byte) (map[string]any, error) {
	decoded, err := codexintegration.DecodeConfig(raw)
	if err != nil {
		return nil, err
	}
	result := map[string]any{}
	for _, key := range []string{"features", "hooks", "plugins", "marketplaces", "projects", "profile"} {
		if value, ok := decoded[key]; ok {
			result[key] = value
		}
	}
	if profiles, ok := decoded["profiles"].(map[string]any); ok {
		projected := map[string]any{}
		for name, raw := range profiles {
			profile, ok := raw.(map[string]any)
			if !ok {
				return nil, safeio.ErrChanged
			}
			row := map[string]any{}
			for _, key := range []string{"features", "hooks", "plugins", "marketplaces", "projects"} {
				if value, ok := profile[key]; ok {
					row[key] = value
				}
			}
			projected[name] = row
		}
		result["profiles"] = projected
	}
	return result, nil
}

func codexQueryMaps(config map[string]any) []map[string]any {
	result := []map[string]any{config}
	if profiles, ok := config["profiles"].(map[string]any); ok {
		for _, value := range profiles {
			if profile, ok := value.(map[string]any); ok {
				result = append(result, profile)
			}
		}
	}
	return result
}

func (s *codexQuerySnapshot) copyConfigAssets(ctx context.Context, profile *codexQueryRoot, config, project map[string]any, extraIDs map[string]bool) error {
	ids := map[string]bool{}
	for id := range extraIDs {
		ids[id] = true
	}
	sourceRoots := map[string]string{}
	gitMarkets := map[string]bool{}
	tables := codexQueryMaps(config)
	if project != nil {
		tables = append(tables, codexQueryMaps(project)...)
	}
	for _, table := range tables {
		if plugins, ok := table["plugins"].(map[string]any); ok {
			for id := range plugins {
				ids[id] = true
			}
		}
		if markets, ok := table["marketplaces"].(map[string]any); ok {
			for name, value := range markets {
				market, ok := value.(map[string]any)
				if !ok {
					return safeio.ErrChanged
				}
				kind, _ := market["source_type"].(string)
				if kind == "git" {
					if !safeCodexQueryName(name) {
						return safeio.ErrChanged
					}
					path := filepath.ToSlash(filepath.Join(".tmp/marketplaces", name))
					if !gitMarkets[name] {
						if profile == nil {
							return safeio.ErrChanged
						}
						if err := s.tree(ctx, profile, path, path, 0, false); err != nil {
							return err
						}
						gitMarkets[name] = true
					}
					continue
				}
				if kind != "local" {
					return safeio.ErrChanged
				}
				if !safeCodexQueryName(name) {
					return safeio.ErrChanged
				}
				// One RPC session observes every installed local marketplace.
				// With project precedence, each source must be expressible before
				// starting the SDK; a dotted name is never a nested-key alias.
				if s.projectMarket && !codexSourceOverrideName(name) {
					return safeio.ErrChanged
				}
				path, ok := market["source"].(string)
				if !ok || !filepath.IsAbs(path) {
					return safeio.ErrChanged
				}
				canonical, err := installregistry.NormalizePath(path, "")
				if err != nil {
					return err
				}
				s.aliases = append(s.aliases, codexQueryPath{original: path, temporary: canonical})
				destination, exists := sourceRoots[path]
				if !exists {
					r, err := selectCodexQueryRoot(ctx, filepath.Dir(canonical))
					if err != nil {
						return err
					}
					s.roots = append(s.roots, r)
					destination = filepath.ToSlash(filepath.Join("query-sources", digest([]byte(path))))
					if err := s.tree(ctx, r, filepath.Base(canonical), destination, 0, false); err != nil {
						return err
					}
					sourceRoots[path] = destination
					s.paths = append(s.paths, codexQueryPath{original: path, temporary: filepath.Join(s.queryHome, filepath.FromSlash(destination))})
				}
				market["source"] = filepath.Join(s.queryHome, filepath.FromSlash(destination))
			}
		}
		if hooks, ok := table["hooks"].(map[string]any); ok {
			if state, ok := hooks["state"].(map[string]any); ok {
				mapped := map[string]any{}
				prefix := filepath.Join(s.home, "config.toml") + ":"
				for key, value := range state {
					if strings.HasPrefix(key, prefix) {
						key = filepath.Join(s.queryHome, "config.toml") + ":" + strings.TrimPrefix(key, prefix)
					}
					if _, exists := mapped[key]; exists {
						return safeio.ErrChanged
					}
					mapped[key] = value
				}
				hooks["state"] = mapped
			}
		}
	}
	if len(ids) > 256 {
		return safeio.ErrChanged
	}
	for id := range ids {
		parts := strings.Split(id, "@")
		if len(parts) != 2 || !safeCodexQueryName(parts[0]) || !safeCodexQueryName(parts[1]) {
			return safeio.ErrChanged
		}
		path := filepath.ToSlash(filepath.Join("plugins/cache", parts[1], parts[0]))
		if profile == nil {
			s.copiedMissing = append(s.copiedMissing, path)
			continue
		}
		if err := s.copyTree(ctx, profile, path, path, 0, true, path); err != nil {
			return err
		}
	}
	return nil
}

func safeCodexQueryName(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 128 && metadataPattern.MatchString(name) && !strings.ContainsAny(name, ":+")
}

func (s *codexQuerySnapshot) originalPath(path string) (string, bool) {
	best := ""
	longest := -1
	for _, mapping := range s.paths {
		relative, err := filepath.Rel(mapping.temporary, path)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && len(mapping.temporary) > longest {
			best, longest = filepath.Join(mapping.original, relative), len(mapping.temporary)
		}
	}
	if longest >= 0 {
		return best, true
	}
	return path, !strings.Contains(path, s.temp.path) && !strings.Contains(path, s.queryHome)
}

func (s *codexQuerySnapshot) mapHooks(rows []map[string]json.RawMessage) error {
	for _, row := range rows {
		if path := stringField(row, "sourcePath"); path != "" {
			mapped, ok := s.originalPath(path)
			if !ok {
				return safeio.ErrChanged
			}
			row["sourcePath"], _ = json.Marshal(mapped)
		}
		key := stringField(row, "key")
		prefix := filepath.Join(s.queryHome, "config.toml") + ":"
		if strings.HasPrefix(key, prefix) {
			row["key"], _ = json.Marshal(filepath.Join(s.home, "config.toml") + ":" + strings.TrimPrefix(key, prefix))
		}
		if command := stringField(row, "command"); strings.Contains(command, s.temp.path) || strings.Contains(command, s.queryHome) {
			return safeio.ErrChanged // no shell-text replacement can establish identity
		}
	}
	return nil
}

func (s *codexQuerySnapshot) mapInstalled(raw []byte) ([]byte, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	entries, err := pluginEntries(raw, "codex")
	if err != nil {
		return nil, err
	}
	for _, row := range entries {
		for _, key := range []string{"installPath", "installedPath", "sourcePath"} {
			if path := stringField(row, key); path != "" {
				mapped, ok := s.originalPath(path)
				if !ok {
					return nil, safeio.ErrChanged
				}
				row[key], _ = json.Marshal(mapped)
			}
		}
		if encoded, ok := row["source"]; ok {
			var source map[string]json.RawMessage
			if json.Unmarshal(encoded, &source) != nil {
				return nil, safeio.ErrChanged
			}
			path := stringField(source, "path")
			if stringField(source, "source") != "local" || path == "" {
				return nil, safeio.ErrChanged
			}
			mapped, ok := s.originalPath(path)
			if !ok {
				return nil, safeio.ErrChanged
			}
			source["path"], _ = json.Marshal(mapped)
			row["source"], _ = json.Marshal(source)
		}
		if encoded, ok := row["marketplaceSource"]; ok {
			var market map[string]json.RawMessage
			if json.Unmarshal(encoded, &market) != nil {
				return nil, safeio.ErrChanged
			}
			switch stringField(market, "sourceType") {
			case "local":
				path := stringField(market, "source")
				mapped, ok := s.originalPath(path)
				if path == "" || !ok {
					return nil, safeio.ErrChanged
				}
				market["source"], _ = json.Marshal(mapped)
				row["marketplaceSource"], _ = json.Marshal(market)
			case "git":
				// This is a Git URL/ref identity, never a local path.
				if stringField(market, "source") == "" {
					return nil, safeio.ErrChanged
				}
			default:
				return nil, safeio.ErrChanged
			}
		}
	}
	envelope["installed"], err = json.Marshal(entries)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope)
}

func selectCodexQueryProfile(ctx context.Context, home string) (*codexQueryRoot, bool, error) {
	r, err := selectCodexQueryRoot(ctx, home)
	if err == nil {
		return r, true, nil
	}
	if !claudeQueryMissing(err) {
		return nil, false, err
	}
	ancestor := filepath.Dir(home)
	for {
		r, err = selectCodexQueryRoot(ctx, ancestor)
		if err == nil {
			relative, relErr := filepath.Rel(ancestor, home)
			if relErr != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				r.close()
				return nil, false, safeio.ErrChanged
			}
			r.missing = append(r.missing, filepath.ToSlash(relative))
			return r, false, r.check(ctx)
		}
		if !claudeQueryMissing(err) || ancestor == filepath.Dir(ancestor) {
			return nil, false, err
		}
		ancestor = filepath.Dir(ancestor)
	}
}

func newCodexQuerySnapshot(ctx context.Context, options Options) (_ *codexQuerySnapshot, returned error) {
	home := toolHome("codex", "global", options.Root, options.Homes, options.Environment)
	home, err := installregistry.NormalizePath(home, options.Homes.UserHome)
	if err != nil {
		return nil, err
	}
	s := &codexQuerySnapshot{home: home}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, s.releaseQueryTemp(s.closeCopied))
			s.close()
		}
	}()
	profile, present, err := selectCodexQueryProfile(ctx, home)
	if err != nil {
		if profile != nil {
			profile.close()
		}
		return nil, err
	}
	s.roots = append(s.roots, profile)
	var raw []byte
	if present {
		raw, err = profile.file(ctx, "config.toml", "", codexintegration.MaxConfigBytes)
		if err != nil {
			return nil, err
		}
	}
	config, err := codexQueryConfig(raw)
	if err != nil {
		return nil, err
	}
	repair, err := codexintegration.PlanOfficialMarketplaceRepair(raw, home)
	if err != nil {
		return nil, err
	}
	if repair != nil {
		markets := config["marketplaces"].(map[string]any)
		for _, id := range repair.IDs {
			snapshot, err := profile.file(ctx, codexintegration.OfficialMarketplaceSnapshot(id), "", codexintegration.OfficialSnapshotLimit)
			if err != nil {
				return nil, err
			}
			if err := codexintegration.ValidateOfficialMarketplaceSnapshot(id, snapshot); err != nil {
				return nil, err
			}
			markets[id].(map[string]any)["source"] = filepath.Join(home, ".tmp", "plugins")
		}
	}
	// These project inputs stay at the original cwd. They are observations,
	// never projected into user-scoped registration or turned into authority.
	project, err := selectCodexQueryRoot(ctx, options.Root)
	if err != nil {
		return nil, err
	}
	s.roots = append(s.roots, project)
	projectConfig, err := project.file(ctx, ".codex/config.toml", "", codexintegration.MaxConfigBytes)
	if err != nil {
		return nil, err
	}
	if _, err := project.file(ctx, ".codex/hooks.json", "", codexintegration.MaxConfigBytes); err != nil {
		return nil, err
	}
	extraIDs := map[string]bool{}
	var projectedProject map[string]any
	if projectConfig != nil {
		projected, err := codexQueryConfig(projectConfig)
		if err != nil {
			return nil, err
		}
		projectedProject = projected
		for _, table := range codexQueryMaps(projected) {
			if markets, ok := table["marketplaces"].(map[string]any); ok && len(markets) != 0 {
				s.projectMarket = true
			}
		}
		if plugins, ok := projected["plugins"].(map[string]any); ok {
			for id := range plugins {
				extraIDs[id] = true
			}
		}
	}
	s.temp, err = newMetadataQueryTemp(ctx, "tenetora-codex-metadata-")
	if err != nil {
		return nil, err
	}
	s.queryHome, err = installregistry.NormalizePath(s.temp.path, "")
	if err != nil {
		return nil, err
	}
	s.paths = append(s.paths, codexQueryPath{original: home, temporary: s.queryHome})
	assetProfile := profile
	if !present {
		assetProfile = nil
	}
	if err := s.copyConfigAssets(ctx, assetProfile, config, projectedProject, extraIDs); err != nil {
		return nil, err
	}
	if err := s.copyTrustBaselines(ctx, assetProfile, config, extraIDs); err != nil {
		return nil, err
	}
	s.config, err = codexintegration.EncodeConfig(config)
	if err != nil {
		return nil, err
	}
	if err := s.write(ctx, "config.toml", s.config); err != nil {
		return nil, err
	}
	if err := s.checkOriginal(ctx); err != nil {
		return nil, err
	}
	if err := s.protectCopiedNamespace(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func codexSnapshotEnvironment(options Options, home string) map[string]string {
	result := make(map[string]string, len(options.Environment)+8)
	for key, value := range options.Environment {
		switch strings.ToUpper(key) {
		case "OPENAI_API_KEY", "OPENAI_TOKEN", "CODEX_API_KEY", "CODEX_AUTH_TOKEN", "AZURE_OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "SSH_AUTH_SOCK":
			continue
		}
		result[key] = value
	}
	for _, key := range []string{"HOME", "USERPROFILE", "CODEX_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TMP", "TEMP"} {
		setSDKEnvironmentValue(result, key, home)
	}
	return result
}

// Query-only isolation preserves the original CLI and RPC contracts. The
// SDK's initialization, logs and databases live solely in this private home.
// Neither copied trust metadata nor a successful query authorizes installation.
func queryCodexMetadataSnapshot(ctx context.Context, options Options, installed bool) (raw []byte, rows []map[string]json.RawMessage, pluginStatus, hookStatus string) {
	ctx = EnsureSDKQueryScope(ctx)
	if SDKQueryRecovery(ctx) != nil {
		return nil, nil, QueryRecoveryRequired, QueryRecoveryRequired
	}
	pluginStatus, hookStatus = "query-unavailable", "query-unavailable"
	if SDKEnvironmentValue(options.Environment, "TENETORA_NATIVE_PLUGINS") == "0" {
		return nil, nil, "query-disabled", "query-disabled"
	}
	if ctx.Err() != nil {
		return nil, nil, "cancelled", "cancelled"
	}
	if executable("codex", options.Environment) == "" {
		return nil, nil, "cli-unavailable", "cli-unavailable"
	}
	snapshot, err := newCodexQuerySnapshot(ctx, options)
	if err != nil {
		if sdkQueryRecovery(err) {
			rememberSDKQueryFailure(ctx, "", err)
			return nil, nil, QueryRecoveryRequired, QueryRecoveryRequired
		}
		if ctx.Err() != nil {
			return nil, nil, "cancelled", "cancelled"
		}
		return nil, nil, "query-unavailable", "query-unavailable"
	}
	defer snapshot.close()
	defer func() {
		recoveryRequired := false
		if err := snapshot.checkCopied(context.Background()); err != nil {
			raw, rows, pluginStatus, hookStatus = nil, nil, "query-unavailable", "query-unavailable"
		}
		if err := snapshot.releaseQueryTemp(snapshot.closeCopied); err != nil {
			rememberSDKQueryFailure(ctx, snapshot.temp.path, err)
			recoveryRequired = true
			raw, rows, pluginStatus, hookStatus = nil, nil, QueryRecoveryRequired, QueryRecoveryRequired
		}
		if err := snapshot.checkOriginal(ctx); err != nil {
			raw, rows, pluginStatus, hookStatus = nil, nil, "state-unreadable", "state-unreadable"
		}
		if ctx.Err() != nil {
			raw, rows, pluginStatus, hookStatus = nil, nil, "cancelled", "cancelled"
		}
		if recoveryRequired {
			raw, rows, pluginStatus, hookStatus = nil, nil, QueryRecoveryRequired, QueryRecoveryRequired
		}
	}()
	query := options
	query.sdkProcesses = snapshot.temp.processes
	query.Environment = codexSnapshotEnvironment(options, snapshot.queryHome)
	if scratch := snapshot.temp.lease.SDKWorkspacePath(); scratch != "" {
		for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
			setSDKEnvironmentValue(query.Environment, key, scratch)
		}
	}
	if installed || snapshot.projectMarket {
		raw, pluginStatus = probe(ctx, query, "codex", "plugin", "list", "--json")
		if pluginStatus == "present" {
			if snapshot.projectMarket {
				query.codexMetadataOverrides, err = snapshot.effectiveSourceOverrides(raw)
				if err != nil {
					return nil, nil, "query-unavailable", "query-unavailable"
				}
			}
			raw, err = snapshot.mapInstalled(raw)
			if err != nil {
				raw, pluginStatus = nil, "query-unavailable"
			}
		}
		if snapshot.projectMarket && pluginStatus != "present" {
			return nil, nil, pluginStatus, "query-unavailable"
		}
		if snapshot.checkCopied(ctx) != nil || snapshot.checkOriginal(ctx) != nil {
			return nil, nil, "query-unavailable", "query-unavailable"
		}
	}
	rows, hookStatus = codexHookInventoryProcess(ctx, query)
	if hookStatus == "present" && snapshot.mapHooks(rows) != nil {
		rows, hookStatus = nil, "query-unavailable"
	}
	if err := snapshot.temp.acceptDeclaredOutputs(ctx); err != nil {
		return nil, nil, "query-unavailable", "query-unavailable"
	}
	return raw, rows, pluginStatus, hookStatus
}

// The original metadata CLI resolves project/global/profile precedence.
// Only its actually selected local source location is overridden for the
// subsequent RPC; no enablement, feature, hook or trust value is overridden.
func (s *codexQuerySnapshot) effectiveSourceOverrides(raw []byte) ([]string, error) {
	entries, err := pluginEntries(raw, "codex")
	if err != nil {
		return nil, err
	}
	selected := map[string]string{}
	for _, entry := range entries {
		var market map[string]json.RawMessage
		if json.Unmarshal(entry["marketplaceSource"], &market) != nil {
			return nil, safeio.ErrChanged
		}
		kind := stringField(market, "sourceType")
		if kind == "git" {
			continue
		}
		name, source := stringField(entry, "marketplaceName"), stringField(market, "source")
		if kind != "local" || !safeCodexQueryName(name) || source == "" {
			return nil, safeio.ErrChanged
		}
		var destination string
		for _, mapping := range s.paths {
			if source == mapping.temporary {
				destination = source
				break
			}
			if source == mapping.original {
				destination = mapping.temporary
				break
			}
		}
		if destination == "" {
			return nil, safeio.ErrChanged
		}
		if previous, ok := selected[name]; ok && previous != destination {
			return nil, safeio.ErrChanged
		}
		selected[name] = destination
	}
	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]string, 0, len(names))
	for _, name := range names {
		override, err := codexSourceOverride(name, selected[name])
		if err != nil {
			return nil, err
		}
		result = append(result, override)
	}
	return result, nil
}

func codexHookInventorySnapshot(ctx context.Context, options Options) ([]map[string]json.RawMessage, string) {
	_, rows, _, status := queryCodexMetadataSnapshot(ctx, options, false)
	return rows, status
}

// CodexInventoryResult reports the two existing SDK metadata contracts. Its
// paths refer to the selected original profile. Trust remains an SDK fact,
// never installation ownership, a user confirmation, or execution permission.
type CodexInventoryResult struct {
	PluginEntries []map[string]json.RawMessage
	Hooks         []map[string]json.RawMessage
	PluginStatus  string
	HookStatus    string
}

// CodexInventory interprets one selected profile through a single private
// snapshot, retaining the original plugin-list CLI and hooks/list RPC APIs.
func CodexInventory(ctx context.Context, selectedHome string, options Options) CodexInventoryResult {
	query := options
	query.Environment = make(map[string]string, len(options.Environment)+1)
	for key, value := range options.Environment {
		query.Environment[key] = value
	}
	query.Environment["CODEX_HOME"] = selectedHome
	raw, hooks, pluginStatus, hookStatus := queryCodexMetadataSnapshot(ctx, query, true)
	result := CodexInventoryResult{Hooks: hooks, PluginStatus: pluginStatus, HookStatus: hookStatus}
	if pluginStatus == "present" {
		entries, err := pluginEntries(raw, "codex")
		if err != nil {
			result.PluginStatus = "invalid"
		} else {
			result.PluginEntries = entries
		}
	}
	return result
}

package environmentstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

const zcodeQueryRegistry = "cli/plugins/installed_plugins.json"
const zcodeQueryConfig = "cli/config.json"

func zcodeSDKUserConfigHome(options Options) (string, error) {
	user := SDKEnvironmentValue(options.Environment, "HOME")
	if runtime.GOOS == "windows" {
		user = SDKEnvironmentValue(options.Environment, "USERPROFILE")
	}
	if user == "" {
		user = options.Homes.UserHome
	}
	user, err := installregistry.NormalizePath(user, options.Homes.UserHome)
	if err != nil {
		return "", err
	}
	return filepath.Join(user, ".zcode"), nil
}

// The file/namespace retention and private-root cleanup primitives are the
// same ones already used by Codex metadata isolation. ZCode's two JSON
// principals and loader result mapping remain a separate SDK contract.
func newZCodeQuerySnapshot(ctx context.Context, selectedHome string, options Options) (_ *codexQuerySnapshot, returned error) {
	home, err := installregistry.NormalizePath(selectedHome, options.Homes.UserHome)
	if err != nil {
		return nil, err
	}
	actual, err := zcodeSDKHome(options)
	if err != nil || actual != home {
		return nil, errors.Join(safeio.ErrChanged, err)
	}
	snapshot := &codexQuerySnapshot{home: home}
	defer func() {
		if returned != nil {
			if acceptancetrace.PayloadEnabled() {
				acceptancetrace.Record("zcode-query-prepare-failed", map[string]any{"cause": returned.Error()})
				if snapshot.temp != nil {
					snapshot.temp.lease.TraceSDKScene(context.Background(), "zcode-prepare-before-cleanup", true)
				}
			}
			returned = errors.Join(returned, snapshot.releaseQueryTemp(snapshot.closeCopied))
			snapshot.close()
		}
	}()
	profile, present, err := selectCodexQueryProfile(ctx, home)
	if err != nil {
		if profile != nil {
			profile.close()
		}
		return nil, err
	}
	snapshot.roots = append(snapshot.roots, profile)
	var registryRaw, configRaw []byte
	if present {
		registryRaw, err = profile.file(ctx, zcodeQueryRegistry, "", 1024*1024)
		if err != nil {
			return nil, err
		}
	}
	configHome, err := zcodeSDKUserConfigHome(options)
	if err != nil {
		return nil, err
	}
	configProfile, configPresent := profile, present
	if configHome != home {
		configProfile, configPresent, err = selectCodexQueryProfile(ctx, configHome)
		if err != nil {
			if configProfile != nil {
				configProfile.close()
			}
			return nil, err
		}
		snapshot.roots = append(snapshot.roots, configProfile)
	}
	if configPresent {
		configRaw, err = configProfile.file(ctx, zcodeQueryConfig, "", 1024*1024)
		if err != nil {
			return nil, err
		}
	}
	snapshot.temp, err = newMetadataQueryTemp(ctx, "tenetora-zcode-metadata-")
	if err != nil {
		return nil, err
	}
	temporaryUser, err := installregistry.NormalizePath(snapshot.temp.path, "")
	if err != nil {
		return nil, err
	}
	snapshot.queryHome = filepath.Join(temporaryUser, ".zcode")
	snapshot.inputByteLimit = zcodeQueryMaxBytes
	snapshot.projectInput = snapshot.zcodeProjectOfficialJSON
	snapshot.paths = append(snapshot.paths, codexQueryPath{original: home, temporary: snapshot.queryHome})
	snapshot.paths = append(snapshot.paths, codexQueryPath{original: filepath.Join(configHome, zcodeQueryConfig), temporary: filepath.Join(snapshot.queryHome, zcodeQueryConfig)})
	if registryRaw != nil {
		projected, err := snapshot.zcodeRegistry(ctx, registryRaw)
		if err != nil {
			return nil, err
		}
		if err := snapshot.write(ctx, ".zcode/"+zcodeQueryRegistry, projected); err != nil {
			return nil, err
		}
	} else {
		snapshot.copiedMissing = append(snapshot.copiedMissing, ".zcode/"+zcodeQueryRegistry)
	}
	if configRaw != nil {
		var config map[string]json.RawMessage
		if strictjson.DecodeBounded(configRaw, &config, 1024*1024) != nil || config == nil {
			return nil, safeio.ErrChanged
		}
		// Only the plugin loader namespace is needed. Provider credentials,
		// account state and unrelated UI/runtime settings are not copied.
		projection := map[string]json.RawMessage{}
		if value, ok := config["plugins"]; ok {
			var plugins map[string]json.RawMessage
			if json.Unmarshal(value, &plugins) != nil || plugins == nil {
				return nil, safeio.ErrChanged
			}
			if rawDirs, present := plugins["dirs"]; present {
				var dirs []string
				if json.Unmarshal(rawDirs, &dirs) != nil || len(dirs) > 256 {
					return nil, safeio.ErrChanged
				}
				for i, path := range dirs {
					selected, err := zcodePath(path, options)
					if err != nil {
						return nil, err
					}
					dirs[i], err = snapshot.zcodeCopySource(ctx, selected)
					if err != nil {
						return nil, err
					}
				}
				plugins["dirs"], _ = json.Marshal(dirs)
			}
			projection["plugins"], _ = json.Marshal(plugins)
		}
		projected, err := json.Marshal(projection)
		if err != nil {
			return nil, err
		}
		if err := snapshot.write(ctx, ".zcode/"+zcodeQueryConfig, projected); err != nil {
			return nil, err
		}
	} else {
		snapshot.copiedMissing = append(snapshot.copiedMissing, ".zcode/"+zcodeQueryConfig)
	}
	seeded, err := snapshot.zcodeColdCache(ctx, options, profile, present, zcodeSeedCatalogRaw)
	if err != nil {
		return nil, err
	}
	if present {
		var err error
		if seeded {
			err = snapshot.zcodeDataDirectories(ctx, profile)
		} else {
			err = snapshot.zcodeOfficialInputs(ctx, profile)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := snapshot.checkCopied(ctx); err != nil {
		return nil, err
	}
	if err := snapshot.checkOriginal(ctx); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func decodeZCodeQueryRegistry(raw []byte) (map[string]json.RawMessage, []map[string]json.RawMessage, error) {
	var envelope map[string]json.RawMessage
	if strictjson.DecodeBounded(raw, &envelope, 1024*1024) != nil || envelope == nil {
		return nil, nil, safeio.ErrChanged
	}
	var version int
	var entries []map[string]json.RawMessage
	if json.Unmarshal(envelope["version"], &version) != nil || version != 1 || json.Unmarshal(envelope["plugins"], &entries) != nil || entries == nil || len(entries) > 256 {
		return nil, nil, safeio.ErrChanged
	}
	return envelope, entries, nil
}

func (s *codexQuerySnapshot) zcodeRegistry(ctx context.Context, raw []byte) ([]byte, error) {
	envelope, entries, err := decodeZCodeQueryRegistry(raw)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		// The SDK ignores pure data rows retained from retired registrations.
		// Preserve their bytes in the projection without inventing a source;
		// any known registration field keeps the original strict path checks.
		if zcodeintegration.IsRegistryDataOnly(entry) {
			continue
		}
		path := stringField(entry, "installPath")
		if !filepath.IsAbs(path) {
			return nil, safeio.ErrChanged
		}
		if err := s.zcodePrepareData(ctx, stringField(entry, "id")); err != nil {
			return nil, err
		}
		private, err := s.zcodeCopySource(ctx, path)
		if err != nil {
			return nil, err
		}
		entry["installPath"], _ = json.Marshal(private)
		if source := stringField(entry, "source"); source == path {
			entry["source"] = entry["installPath"]
		}
	}
	envelope["plugins"], _ = json.Marshal(entries)
	return json.Marshal(envelope)
}

func (s *codexQuerySnapshot) zcodeCopySource(ctx context.Context, path string) (string, error) {
	for _, mapping := range s.paths {
		if mapping.original == path && strings.HasPrefix(mapping.temporary, filepath.Join(filepath.Dir(s.queryHome), "query-plugins")+string(filepath.Separator)) {
			return mapping.temporary, nil
		}
	}
	canonical, err := installregistry.NormalizePath(path, "")
	if err != nil {
		return "", err
	}
	root, err := selectCodexQueryRoot(ctx, filepath.Dir(canonical))
	if err != nil {
		return "", err
	}
	s.roots = append(s.roots, root)
	destination := filepath.ToSlash(filepath.Join("query-plugins", digest([]byte(path))))
	if err := s.tree(ctx, root, filepath.Base(canonical), destination, 0, true); err != nil {
		return "", err
	}
	private := filepath.Join(filepath.Dir(s.queryHome), filepath.FromSlash(destination))
	s.aliases = append(s.aliases, codexQueryPath{original: path, temporary: canonical})
	s.paths = append(s.paths, codexQueryPath{original: path, temporary: private})
	return private, nil
}

func (s *codexQuerySnapshot) mapZCodeInventory(entries []map[string]json.RawMessage) error {
	mapPath := func(row map[string]json.RawMessage, key string) error {
		if _, ok := row[key]; !ok {
			return nil
		}
		if bytes.Equal(bytes.TrimSpace(row[key]), []byte("null")) {
			return nil
		}
		path := stringField(row, key)
		if path == "" {
			return safeio.ErrChanged
		}
		mapped, ok := s.originalPath(path)
		if !ok {
			return safeio.ErrChanged
		}
		row[key], _ = json.Marshal(mapped)
		return nil
	}
	for _, entry := range entries {
		for _, key := range []string{"rootPath", "manifestPath", "dataPath"} {
			if err := mapPath(entry, key); err != nil {
				return err
			}
		}
		for _, collection := range []struct{ key, path string }{{"hookDetails", "sourcePath"}, {"diagnostics", "path"}} {
			encoded, exists := entry[collection.key]
			if !exists {
				continue
			}
			var rows []map[string]json.RawMessage
			if json.Unmarshal(encoded, &rows) != nil || rows == nil || len(rows) > 256 {
				return safeio.ErrChanged
			}
			for _, row := range rows {
				if err := mapPath(row, collection.path); err != nil {
					return err
				}
				privateRoot := filepath.Dir(s.queryHome)
				if command := stringField(row, "command"); strings.Contains(command, privateRoot) {
					return safeio.ErrChanged // no shell/program-text substitution
				}
				if encoded, ok := row["args"]; ok {
					var args []string
					if json.Unmarshal(encoded, &args) != nil {
						return safeio.ErrChanged
					}
					for _, arg := range args {
						if strings.Contains(arg, privateRoot) {
							return safeio.ErrChanged
						}
					}
				}
			}
			entry[collection.key], _ = json.Marshal(rows)
		}
	}
	return nil
}

// ZCodeInventory uses the existing plugins/list JSON API in a private storage
// snapshot. It does not install, enable or approve anything in the selected
// profile. SDK initialization and official builtin extraction stay private.
func ZCodeInventory(ctx context.Context, selectedHome string, options Options) (entries []map[string]json.RawMessage, status string) {
	ctx = EnsureSDKQueryScope(ctx)
	if SDKQueryRecovery(ctx) != nil {
		return nil, QueryRecoveryRequired
	}
	if SDKEnvironmentValue(options.Environment, "TENETORA_NATIVE_PLUGINS") == "0" {
		return nil, "query-disabled"
	}
	if ctx.Err() != nil {
		return nil, "cancelled"
	}
	if executable("zcode", options.Environment) == "" {
		return nil, "cli-unavailable"
	}
	snapshot, err := newZCodeQuerySnapshot(ctx, selectedHome, options)
	if err != nil {
		if sdkQueryRecovery(err) {
			rememberSDKQueryFailure(ctx, "", err)
			return nil, QueryRecoveryRequired
		}
		if ctx.Err() != nil {
			return nil, "cancelled"
		}
		return nil, "query-unavailable"
	}
	defer snapshot.close()
	defer func() {
		recoveryRequired := false
		if snapshot.checkCopied(context.Background()) != nil {
			entries, status = nil, "query-unavailable"
		}
		cleanupErr := snapshot.releaseQueryTemp(snapshot.closeCopied)
		rememberSDKQueryFailure(ctx, snapshot.temp.path, cleanupErr)
		recoveryRequired = cleanupErr != nil
		if cleanupErr != nil {
			entries, status = nil, "query-unavailable"
		}
		if snapshot.checkOriginal(ctx) != nil {
			entries, status = nil, "state-unreadable"
		}
		if ctx.Err() != nil {
			entries, status = nil, "cancelled"
		}
		if recoveryRequired {
			entries, status = nil, QueryRecoveryRequired
		}
	}()
	query := options
	query.sdkProcesses = snapshot.temp.processes
	query.Environment = codexSnapshotEnvironment(options, filepath.Dir(snapshot.queryHome))
	setSDKEnvironmentValue(query.Environment, "ZCODE_STORAGE_DIR", snapshot.queryHome)
	setSDKEnvironmentValue(query.Environment, "ZCODE_HOME", snapshot.queryHome)
	raw, status := probe(ctx, query, "zcode", "plugins", "list", "--json")
	if status != "present" {
		return nil, status
	}
	entries, err = pluginEntries(raw, "claude")
	if err != nil {
		return nil, "invalid"
	}
	if err := snapshot.mapZCodeInventory(entries); err != nil {
		return nil, "query-unavailable"
	}
	if err := snapshot.temp.acceptDeclaredOutputs(ctx); err != nil {
		return nil, "query-unavailable"
	}
	return entries, "present"
}

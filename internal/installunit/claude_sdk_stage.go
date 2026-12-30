package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/claudeintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// The SDK may replace whole cache directories or discard extension fields.
// Its mutating commands therefore run only in one private disposable profile.
// Stage output is data for a later Go publication, never ownership/approval.
type claudeStage struct {
	closeMu                              sync.Mutex
	closed                               bool
	closeErr                             error
	root, source, config, cache, version string
	files                                map[string][]byte
	managed                              map[string][]byte
	temporary                            *safeio.PrivateTemp
	clean                                bool
	packageInput                         *claudeintegration.Package
	identity                             []byte
}

type claudeSDKCleanupFailure struct{ cause error }

func (e *claudeSDKCleanupFailure) Error() string {
	return "Claude private SDK stage cleanup is incomplete: " + e.cause.Error()
}
func (e *claudeSDKCleanupFailure) Unwrap() error { return e.cause }
func (c *claudeStage) close() (returned error) {
	if c == nil {
		return nil
	}
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closed {
		return c.closeErr
	}
	defer func() { c.closed = true; c.closeErr = returned }()
	if c.temporary == nil {
		return nil
	}
	temporary := c.temporary
	if !c.clean {
		c.temporary = nil
		return &claudeSDKCleanupFailure{errors.Join(errors.New("SDK writers are not confirmed closed; private scene preserved"), temporary.Close())}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if c.packageInput != nil {
		if err := c.acceptKnownOutputs(ctx, *c.packageInput); err != nil {
			c.temporary = nil
			return errors.Join(err, temporary.Close())
		}
	}
	c.temporary = nil
	return temporary.Cleanup(ctx)
}

type claudeSDKBuffer struct {
	bytes.Buffer
	limit int
}

func (b *claudeSDKBuffer) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > b.limit {
		return 0, errors.New("Claude SDK output exceeds its bound")
	}
	return b.Buffer.Write(raw)
}

func claudeSDKEnvironment(options Options, root, config string, stage bool) []string {
	selected := map[string]string{}
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"} {
		if value := environmentstatus.SDKEnvironmentValue(options.Environment, key); value != "" {
			selected[key] = value
		}
	}
	selected["HOME"], selected["USERPROFILE"], selected["CLAUDE_CONFIG_DIR"] = root, root, config
	selected["CI"], selected["TERM"], selected["NO_COLOR"] = "1", "dumb", "1"
	selected["DISABLE_AUTOUPDATER"], selected["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1", "1"
	selected["GIT_CONFIG_NOSYSTEM"], selected["GIT_CONFIG_GLOBAL"] = "1", filepath.Join(root, "absent-git-config")
	if stage {
		selected["XDG_CONFIG_HOME"], selected["XDG_CACHE_HOME"], selected["XDG_DATA_HOME"] = filepath.Join(root, "xdg-config"), filepath.Join(root, "xdg-cache"), filepath.Join(root, "xdg-data")
		selected["TMPDIR"], selected["TMP"], selected["TEMP"] = filepath.Join(root, "tmp"), filepath.Join(root, "tmp"), filepath.Join(root, "tmp")
		selected["APPDATA"], selected["LOCALAPPDATA"] = filepath.Join(root, "appdata"), filepath.Join(root, "localappdata")
		selected["TENETORA_HOME"], selected["TENETORA_REGISTRY_HOME"] = filepath.Join(root, "unused-runtime"), filepath.Join(root, "unused-runtime")
		selected["TENETORA_NATIVE_PLUGINS"], selected["TENETORA_HOOK_TIMING"] = "0", "off"
	}
	keys := make([]string, 0, len(selected))
	for key := range selected {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	values := make([]string, 0, len(keys))
	for _, key := range keys {
		values = append(values, key+"="+selected[key])
	}
	return values
}

type claudeSDKMetadataFailure struct{ message string }

func (e *claudeSDKMetadataFailure) Error() string { return e.message }

type claudeSDKCommandFailure struct {
	clean   bool
	message string
	cause   error
}

func (e *claudeSDKCommandFailure) Error() string { return e.message }
func (e *claudeSDKCommandFailure) Unwrap() error { return e.cause }
func (c *claudeStage) observeFailure(err error) {
	var failure *claudeSDKCommandFailure
	if errors.As(err, &failure) && !failure.clean {
		c.clean = false
	}
}

func claudeSDKCommand(ctx context.Context, command, cwd string, environment []string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, errout := &claudeSDKBuffer{limit: 1024 * 1024}, &claudeSDKBuffer{limit: 256 * 1024}
	result, err := verification.RunHostProcess(ctx, cwd, append([]string{command}, args...), 60*time.Second, environment, strings.NewReader(""), out, errout)
	observed, captured := result.ObservedProcess()
	acceptancetrace.Payload("sdk-command-result", map[string]any{"sdk": "claude", "argv": append([]string{command}, args...), "cwd": cwd,
		"result": result, "original_process": observed, "captured": captured, "stdout_base64": out.Bytes(), "stderr_base64": errout.Bytes()})
	if err != nil || !result.Passed || result.ExitCode != 0 || !result.ProcessTreeClean {
		message := inputguard.RedactOutput(strings.TrimSpace(errout.String()))
		if len(message) > 2000 {
			message = message[:2000]
		}
		return nil, &claudeSDKCommandFailure{clean: result.ProcessTreeClean, message: fmt.Sprintf("Claude SDK command did not complete cleanly (exit=%d, clean=%t): %s", result.ExitCode, result.ProcessTreeClean, message), cause: errors.Join(err, ErrConflict)}
	}
	return append([]byte(nil), out.Bytes()...), nil
}

var claudeSDKVersion = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?(?:\s|$)`)

func (s *selected) stageClaudeSDK(ctx context.Context, payload claudeintegration.Package) (result *claudeStage, returned error) {
	if s.claude == nil || s.claude.sdk == "" {
		return nil, ErrUnsupported
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return nil, err
	}
	if err := s.checkClaudeSDK(ctx); err != nil {
		return nil, err
	}
	temporary, err := safeio.NewPrivateTemp(ctx, "tenetora-claude-unit-")
	if err != nil {
		return nil, err
	}
	root := temporary.Path()
	stage := &claudeStage{root: root, source: filepath.Join(root, "source"), config: filepath.Join(root, "config"), files: map[string][]byte{}, managed: map[string][]byte{}, temporary: temporary, clean: true, packageInput: &payload}
	defer func() {
		if returned != nil {
			stage.observeFailure(returned)
			if cleanupErr := stage.close(); cleanupErr != nil {
				returned = errors.Join(returned, &claudeSDKCleanupFailure{cleanupErr})
			}
		}
	}()
	store := temporary.Store()
	sceneNames := []string{"source", "config", "project", "tmp", "appdata", "localappdata"}
	for _, name := range sceneNames {
		if err := store.EnsureDirectory(ctx, name); err != nil {
			return nil, err
		}
	}
	if err := temporary.Check(ctx); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(payload.Files))
	for name := range payload.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := store.PublishModeContext(ctx, filepath.ToSlash(filepath.Join("source", name)), payload.Files[name], 0600); err != nil {
			return nil, err
		}
	}
	if err := prepareClaudeSDKOutputs(ctx, temporary, payload); err != nil {
		return nil, err
	}
	stage.identity, err = store.ReadFile("config/.claude.json", claudeMetadataBytes)
	if err != nil {
		return nil, err
	}
	// Go authors the complete candidate; the official SDK only verifies that
	// its loader recognizes it. SDK atomic rewrites must never be promoted to
	// original creator objects or grants to delete a newly discovered file.
	if err := temporary.ProtectDirectories(ctx); err != nil {
		return nil, err
	}
	environment := claudeSDKEnvironment(s.options, root, stage.config, true)
	cwd := filepath.Join(root, "project")
	if err := temporary.Check(ctx); err != nil {
		return nil, err
	}
	version, err := claudeSDKCommand(ctx, s.claude.sdk, cwd, environment, "--version")
	if err != nil {
		return nil, err
	}
	match := claudeSDKVersion.FindString(strings.TrimSpace(string(version)))
	if match == "" {
		return nil, &claudeSDKMetadataFailure{message: "Claude SDK did not identify a supported version"}
	}
	stage.version = strings.TrimSpace(match)
	for _, args := range [][]string{{"plugin", "marketplace", "add", "--help"}, {"plugin", "install", "--help"}} {
		if err := s.checkRoots(ctx, true); err != nil {
			return nil, err
		}
		if err := s.checkClaudeSDK(ctx); err != nil {
			return nil, err
		}
		if err := temporary.Check(ctx); err != nil {
			return nil, err
		}
		if _, err := claudeSDKCommand(ctx, s.claude.sdk, cwd, environment, args...); err != nil {
			return nil, err
		}
	}
	if err := temporary.Check(ctx); err != nil {
		return nil, err
	}
	inventory, err := claudeSDKCommand(ctx, s.claude.sdk, cwd, environment, "plugin", "list", "--json")
	if err != nil {
		return nil, err
	}
	cache, err := claudeStageInventory(inventory, stage.config, payload.Version)
	if err != nil {
		return nil, err
	}
	stage.cache = cache
	if err := temporary.Check(ctx); err != nil {
		return nil, err
	}
	if err := claudeReadStagePackage(ctx, stage, payload); err != nil {
		return nil, err
	}
	for kind, name := range map[string]string{"settings": "settings.json", "installed": "plugins/installed_plugins.json", "marketplaces": "plugins/known_marketplaces.json"} {
		raw, err := store.ReadFile(filepath.ToSlash(filepath.Join("config", name)), claudeMetadataBytes)
		if err != nil {
			return nil, err
		}
		projection, _, err := claudeSplitMetadata(kind, raw)
		if err != nil {
			return nil, err
		}
		stage.managed[kind] = projection
		if err := temporary.AcceptOutput(ctx, filepath.ToSlash(filepath.Join("config", name)), raw); err != nil {
			return nil, fmt.Errorf("accept prepared Claude output %s: %w", name, err)
		}
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return nil, err
	}
	if err := s.checkClaudeSDK(ctx); err != nil {
		return nil, err
	}
	if err := temporary.Check(ctx); err != nil {
		return nil, err
	}
	// All SDK commands have confirmed process-tree closure. Stage outputs are
	// now validated in memory; remove only the original private SDK namespace
	// before any user target publication, preserving uncertain scenes on error.
	cleanupErr := stage.close()
	if cleanupErr != nil {
		return nil, &claudeSDKCleanupFailure{cleanupErr}
	}
	return stage, nil
}

func (c *claudeStage) acceptKnownOutputs(ctx context.Context, payload claudeintegration.Package) error {
	if err := c.temporary.Check(ctx); err != nil {
		return err
	}
	c.cache = filepath.Join(c.config, "plugins/cache", claudeMetadataMarket, "tenetora", payload.Version)
	if _, err := os.Lstat(c.cache); err == nil {
		if err := claudeReadStagePackage(ctx, c, payload); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for kind, name := range map[string]string{"settings": "settings.json", "installed": "plugins/installed_plugins.json", "marketplaces": "plugins/known_marketplaces.json"} {
		relative := filepath.ToSlash(filepath.Join("config", name))
		raw, err := c.temporary.Store().ReadFile(relative, claudeMetadataBytes)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if _, _, err := claudeSplitMetadata(kind, raw); err != nil {
			return err
		}
		if err := c.temporary.AcceptOutput(ctx, relative, raw); err != nil {
			return err
		}
	}
	if c.identity != nil {
		raw, err := c.temporary.Store().ReadFile("config/.claude.json", claudeMetadataBytes)
		if err != nil {
			return err
		}
		var before, after map[string]json.RawMessage
		if strictjson.Decode(c.identity, &before) != nil || strictjson.Decode(raw, &after) != nil || after == nil ||
			!bytes.Equal(before["userID"], after["userID"]) || !bytes.Equal(before["machineID"], after["machineID"]) {
			return errors.New("Claude private SDK identity changed its original principals")
		}
		// This throwaway identity is never copied to user state or used for
		// trust. Only its original, retained object may advance local counters.
		if err := c.temporary.AcceptPreparedOutput(ctx, "config/.claude.json", raw); err != nil {
			return err
		}
	}
	return nil
}

func prepareClaudeSDKOutputs(ctx context.Context, temporary *safeio.PrivateTemp, payload claudeintegration.Package) error {
	source := filepath.Join(temporary.Path(), "source")
	cache := filepath.Join(temporary.Path(), "config/plugins/cache", claudeMetadataMarket, "tenetora", payload.Version)
	stamp := time.Now().UTC().Format(time.RFC3339)
	directorySource := map[string]any{"source": "directory", "path": source}
	documents := map[string]any{
		"config/settings.json": map[string]any{
			"enabledPlugins":         map[string]any{claudeMetadataPlugin: true},
			"extraKnownMarketplaces": map[string]any{claudeMetadataMarket: map[string]any{"source": directorySource}},
		},
		"config/plugins/installed_plugins.json": map[string]any{"version": 2, "plugins": map[string]any{
			claudeMetadataPlugin: []any{map[string]any{"scope": "user", "installPath": cache, "version": payload.Version, "installedAt": stamp, "lastUpdated": stamp}},
		}},
		"config/plugins/known_marketplaces.json": map[string]any{claudeMetadataMarket: map[string]any{
			"source": directorySource, "installLocation": source, "lastUpdated": stamp,
		}},
	}
	identity, err := claudeintegration.PrivateProfileIdentity()
	if err != nil {
		return err
	}
	outputs := map[string][]byte{"config/.claude.json": identity}
	for name, document := range documents {
		raw, err := json.Marshal(document)
		if err != nil {
			return err
		}
		outputs[name] = raw
	}
	for name, raw := range payload.Files {
		outputs[filepath.ToSlash(filepath.Join("config/plugins/cache", claudeMetadataMarket, "tenetora", payload.Version, name))] = raw
	}
	for path, raw := range outputs {
		limit := int64(claudeMetadataBytes)
		if strings.Contains(path, "/plugins/cache/") {
			limit = maxFileBytes
		}
		if int64(len(raw)) > limit {
			return errors.New("Claude SDK prepared output exceeds its bound")
		}
		mode := fs.FileMode(0644)
		if runtime.GOOS == "windows" {
			mode = 0600
		}
		if err := temporary.Store().PublishModeContext(ctx, path, raw, mode); err != nil {
			return fmt.Errorf("Claude SDK prepared output %s (mode %#o): %w", path, mode, err)
		}
	}
	return nil
}
func claudeStageInventory(raw []byte, home, version string) (string, error) {
	var rows []map[string]json.RawMessage
	if err := strictjson.Decode(raw, &rows); err != nil {
		return "", &claudeSDKMetadataFailure{message: "Claude SDK does not provide the expected JSON inventory API"}
	}
	if len(rows) == 0 || len(rows) > 65 {
		return "", errors.New("Claude stage has an unexpected plugin inventory")
	}
	var row map[string]json.RawMessage
	seen := map[string]bool{}
	for _, candidate := range rows {
		var id string
		if candidate == nil || json.Unmarshal(candidate["id"], &id) != nil || id == "" || seen[id] {
			return "", errors.New("Claude stage has a malformed or duplicate plugin entry")
		}
		seen[id] = true
		if id == claudeMetadataPlugin {
			row = candidate
			continue
		}
		if !claudeStageBuiltin(candidate, id) {
			return "", errors.New("Claude stage has an unexpected plugin entry")
		}
	}
	if row == nil {
		return "", errors.New("Claude stage is missing the requested user plugin")
	}
	var id, scope, gotVersion, install string
	var enabled bool
	for key, value := range map[string]*string{"id": &id, "scope": &scope, "version": &gotVersion, "installPath": &install} {
		if raw, ok := row[key]; !ok || json.Unmarshal(raw, value) != nil {
			return "", errors.New("Claude stage plugin inventory is incomplete")
		}
	}
	if json.Unmarshal(row["enabled"], &enabled) != nil || !enabled || id != claudeMetadataPlugin || scope != "user" || gotVersion != version {
		return "", errors.New("Claude stage did not install the requested enabled user plugin")
	}
	if raw, present := row["errors"]; present {
		var failures []string
		if json.Unmarshal(raw, &failures) != nil || failures == nil || len(failures) != 0 {
			return "", errors.New("Claude stage plugin has SDK load errors")
		}
	}
	if raw, present := row["folderVersion"]; present {
		var folderVersion string
		if json.Unmarshal(raw, &folderVersion) != nil || folderVersion != version {
			return "", errors.New("Claude stage folder version differs from the requested plugin")
		}
	}
	expected := filepath.Join(home, "plugins", "cache", claudeMetadataMarket, "tenetora", version)
	canonical, err := filepath.EvalSymlinks(install)
	if err != nil || canonical != expected || install != expected {
		return "", errors.New("Claude stage cache is outside the exact verified local-package location")
	}
	if value, present := row["readFromFolder"]; present && !bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		var folder string
		if json.Unmarshal(value, &folder) != nil {
			return "", errors.New("Claude stage folder locator is invalid")
		}
		expectedSource := filepath.Join(filepath.Dir(home), "source")
		if folder != expected && folder != expectedSource {
			return "", errors.New("Claude stage inventory unexpectedly selects an external folder")
		}
	}
	return expected, nil
}

// These SDK-owned entries were observed in Claude 2.1.341's native empty
// profile inventory. They describe builtins, not filesystem installations;
// none may contribute a source, cache path, approval or managed projection.
func claudeStageBuiltin(row map[string]json.RawMessage, id string) bool {
	switch id {
	case "cc-plugin-agents-md@builtin", "cc-plugin-plugin-authoring@builtin", "cc-plugin-privacy@builtin", "cc-plugin-verbs@builtin":
	default:
		return false
	}
	var version, scope string
	var enabled, defaultEnabled bool
	if json.Unmarshal(row["version"], &version) != nil || version != "unknown" ||
		json.Unmarshal(row["scope"], &scope) != nil || scope != "user" ||
		json.Unmarshal(row["enabled"], &enabled) != nil ||
		json.Unmarshal(row["defaultEnabled"], &defaultEnabled) != nil ||
		bytes.Equal(bytes.TrimSpace(row["enabled"]), []byte("null")) || bytes.Equal(bytes.TrimSpace(row["defaultEnabled"]), []byte("null")) {
		return false
	}
	for key, raw := range row {
		switch key {
		case "id", "version", "scope", "enabled", "defaultEnabled":
		case "hasUserConfig":
			var value bool
			if json.Unmarshal(raw, &value) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
				return false
			}
		case "displayName", "summary", "category":
			var value string
			if json.Unmarshal(raw, &value) != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func claudeReadStagePackage(ctx context.Context, stage *claudeStage, payload claudeintegration.Package) error {
	if stage.temporary == nil {
		return ErrConflict
	}
	cachePrefix, err := filepath.Rel(stage.root, stage.cache)
	if err != nil || cachePrefix == "." || !filepath.IsLocal(cachePrefix) {
		return errors.Join(ErrConflict, err)
	}
	cachePrefix = filepath.ToSlash(cachePrefix)
	cache := stage.temporary.Store()
	count := 0
	err = filepath.WalkDir(stage.cache, func(absolute string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		relative, err := filepath.Rel(stage.cache, absolute)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrConflict
		}
		if entry.IsDir() {
			return nil
		}
		name := filepath.ToSlash(relative)
		expected, present := payload.Files[name]
		if !present || !entry.Type().IsRegular() {
			return errors.New("Claude stage cache contains an unexpected resource")
		}
		raw, err := cache.ReadFile(cachePrefix+"/"+name, maxFileBytes)
		if err != nil || !bytes.Equal(raw, expected) {
			return errors.New("Claude stage cache differs from the verified producer")
		}
		stage.files[name] = raw
		count++
		return nil
	})
	if err != nil {
		return err
	}
	if count != 21 {
		return errors.New("Claude stage cache resource inventory is incomplete")
	}
	for name, raw := range stage.files {
		if err := stage.temporary.AcceptOutput(ctx, cachePrefix+"/"+name, raw); err != nil {
			return fmt.Errorf("accept prepared Claude cache %s: %w", name, err)
		}
	}
	return nil
}

var _ io.Writer = (*claudeSDKBuffer)(nil)

func (c *claudeStage) managedForActual(spec claudeSpec, storeRoot string) (map[string][]byte, error) {
	result := map[string][]byte{}
	source, cache := filepath.Join(storeRoot, filepath.FromSlash(spec.SourceRoot)), filepath.Join(storeRoot, filepath.FromSlash(spec.CacheRoot))
	for kind, raw := range c.managed {
		data, err := claudeMetadataDesired(kind, raw)
		if err != nil {
			return nil, err
		}
		switch kind {
		case "settings", "marketplaces":
			row, ok := data["marketplace"].(map[string]any)
			if !ok {
				return nil, ErrConflict
			}
			descriptor, ok := row["source"].(map[string]any)
			if !ok || descriptor["path"] != c.source {
				return nil, ErrConflict
			}
			descriptor["path"] = source
			if kind == "marketplaces" {
				if row["installLocation"] != c.source {
					return nil, ErrConflict
				}
				row["installLocation"] = source
			}
		case "installed":
			row, ok := data["user"].(map[string]any)
			if !ok || row["installPath"] != c.cache {
				return nil, ErrConflict
			}
			row["installPath"] = cache
		default:
			return nil, ErrConflict
		}
		rebased, err := json.Marshal(claudeMetadataEnvelope{claudeMetadataProjectionFormat, kind, data})
		if err != nil {
			return nil, err
		}
		if _, err := claudeMetadataDesired(kind, rebased); err != nil {
			return nil, err
		}
		if bytes.Contains(rebased, []byte(c.root)) {
			return nil, errors.New("Claude staged metadata retained a temporary locator")
		}
		result[kind] = rebased
	}
	if len(result) != 3 {
		return nil, ErrConflict
	}
	return result, nil
}

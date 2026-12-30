package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lcgyl/tenetora/internal/acceptancetrace"
	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/verification"
)

// Codex replaces cache directories and marketplace tables during re-add.
// Mutating SDK commands therefore run only in a private disposable profile.
// Only verified package bytes and the three managed config leaves survive.
type codexStage struct {
	closeMu                              sync.Mutex
	closed                               bool
	closeErr                             error
	root, source, config, cache, version string
	lease                                *safeio.PrivateTemp
	clean                                bool
	packageInput                         *codexintegration.Package
}

type codexSDKCleanupFailure struct {
	root  string
	cause error
}

func (e *codexSDKCleanupFailure) Error() string {
	return fmt.Sprintf("Codex private SDK cleanup is not confirmed at %s: %v", e.root, e.cause)
}
func (e *codexSDKCleanupFailure) Unwrap() error { return e.cause }

func (s *codexStage) close() (returned error) {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return s.closeErr
	}
	defer func() { s.closed = true; s.closeErr = returned }()
	if s.lease == nil {
		return nil
	}
	lease := s.lease
	if !s.clean {
		s.lease = nil
		return &codexSDKCleanupFailure{s.root, errors.Join(errors.New("SDK writers are not confirmed closed; private scene preserved"), lease.Close())}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.packageInput != nil {
		if err := s.acceptKnownOutputs(ctx, *s.packageInput); err != nil {
			s.lease = nil
			return &codexSDKCleanupFailure{s.root, errors.Join(err, lease.Close())}
		}
	}
	s.lease = nil
	if err := lease.Cleanup(ctx); err != nil {
		return &codexSDKCleanupFailure{s.root, err}
	}
	return nil
}

type codexSDKCommandFailure struct {
	clean bool
	cause error
	text  string
}

func (e *codexSDKCommandFailure) Error() string { return e.text }
func (e *codexSDKCommandFailure) Unwrap() error { return e.cause }

type codexSDKMetadataFailure struct{ message string }

func (e *codexSDKMetadataFailure) Error() string { return e.message }

type codexSDKBuffer struct {
	bytes.Buffer
	limit int
}

func (b *codexSDKBuffer) Write(raw []byte) (int, error) {
	if b.Len()+len(raw) > b.limit {
		return 0, errors.New("Codex SDK output exceeds its bound")
	}
	return b.Buffer.Write(raw)
}

func codexStageEnvironment(o Options, root, config string) []string {
	selected := map[string]string{}
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "SystemRoot", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"} {
		if key == "SYSTEMROOT" && runtime.GOOS == "windows" {
			continue
		}
		if value := environmentstatus.SDKEnvironmentValue(o.Environment, key); value != "" {
			selected[key] = value
		}
	}
	selected["HOME"], selected["USERPROFILE"], selected["CODEX_HOME"] = filepath.Join(root, "home"), filepath.Join(root, "home"), config
	selected["CI"], selected["NO_COLOR"], selected["TERM"] = "1", "1", "dumb"
	selected["XDG_CONFIG_HOME"], selected["XDG_CACHE_HOME"], selected["XDG_DATA_HOME"] = filepath.Join(root, "xdg-config"), filepath.Join(root, "xdg-cache"), filepath.Join(root, "xdg-data")
	selected["TMPDIR"] = filepath.Join(root, "tmp")
	selected["TMP"], selected["TEMP"] = selected["TMPDIR"], selected["TMPDIR"]
	selected["APPDATA"], selected["LOCALAPPDATA"] = filepath.Join(root, "appdata"), filepath.Join(root, "localappdata")
	selected["GIT_CONFIG_NOSYSTEM"], selected["GIT_CONFIG_GLOBAL"] = "1", filepath.Join(root, "absent-git-config")
	selected["TENETORA_HOME"], selected["TENETORA_REGISTRY_HOME"] = filepath.Join(root, "unused-runtime"), filepath.Join(root, "unused-runtime")
	selected["TENETORA_NATIVE_PLUGINS"], selected["TENETORA_HOOK_TIMING"] = "0", "off"
	keys := make([]string, 0, len(selected))
	for key := range selected {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key+"="+selected[key])
	}
	return out
}

func codexSDKCommand(ctx context.Context, command, cwd string, environment []string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, errout := &codexSDKBuffer{limit: 1024 * 1024}, &codexSDKBuffer{limit: 256 * 1024}
	result, err := verification.RunHostProcess(ctx, cwd, append([]string{command}, args...), 60*time.Second, environment, strings.NewReader(""), out, errout)
	observed, captured := result.ObservedProcess()
	acceptancetrace.Payload("sdk-command-result", map[string]any{"sdk": "codex", "argv": append([]string{command}, args...), "cwd": cwd,
		"result": result, "original_process": observed, "captured": captured, "stdout_base64": out.Bytes(), "stderr_base64": errout.Bytes()})
	if err != nil || !result.Passed || result.ExitCode != 0 || !result.ProcessTreeClean {
		message := inputguard.RedactOutput(strings.TrimSpace(errout.String()))
		if len(message) > 2000 {
			message = message[:2000]
		}
		return nil, &codexSDKCommandFailure{clean: result.ProcessTreeClean, cause: errors.Join(err, ErrConflict), text: fmt.Sprintf("Codex SDK command did not complete cleanly (exit=%d, clean=%t): %s", result.ExitCode, result.ProcessTreeClean, message)}
	}
	return bytes.Clone(out.Bytes()), nil
}

var codexSDKVersion = lazypattern.New(`^codex-cli ([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?)(?:\s|$)`)

func (s *selected) stageCodexSDK(ctx context.Context, payload codexintegration.Package) (result *codexStage, returned error) {
	if s.codex == nil || s.codex.sdk == "" {
		return nil, ErrUnsupported
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return nil, err
	}
	if err := s.checkCodexSDK(ctx); err != nil {
		return nil, err
	}
	lease, err := safeio.NewPrivateTemp(ctx, "tenetora-codex-unit-")
	if err != nil {
		return nil, err
	}
	root := lease.Path()
	stage := &codexStage{root: root, source: filepath.Join(root, "source"), config: filepath.Join(root, "codex"), lease: lease, clean: true, packageInput: &payload}
	defer func() {
		if returned != nil {
			var command *codexSDKCommandFailure
			if errors.As(returned, &command) && !command.clean {
				stage.clean = false
			}
			returned = errors.Join(returned, stage.close())
		}
	}()
	store := lease.Store()
	sceneNames := []string{"source", "codex", "home", "project", "tmp", "appdata", "localappdata", "xdg-config", "xdg-cache", "xdg-data"}
	for _, name := range sceneNames {
		if err := store.EnsureDirectory(ctx, name); err != nil {
			return nil, err
		}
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
	if err := prepareCodexSDKOutputs(ctx, lease, stage.source, payload); err != nil {
		return nil, err
	}
	if err := lease.ProtectDirectories(ctx); err != nil {
		return nil, err
	}
	environment, cwd := codexStageEnvironment(s.options, root, stage.config), filepath.Join(root, "project")
	version, err := codexSDKCommand(ctx, s.codex.sdk, cwd, environment, "--version")
	if err != nil {
		return nil, err
	}
	match := codexSDKVersion.FindStringSubmatch(strings.TrimSpace(string(version)))
	if len(match) != 2 {
		return nil, &codexSDKMetadataFailure{"Codex SDK did not identify its supported CLI version"}
	}
	stage.version = match[1]
	for _, args := range [][]string{{"plugin", "marketplace", "add", "--help"}, {"plugin", "add", "--help"}} {
		if err := lease.Check(ctx); err != nil {
			return nil, err
		}
		if err := s.checkRoots(ctx, true); err != nil {
			return nil, err
		}
		if err := s.checkCodexSDK(ctx); err != nil {
			return nil, err
		}
		if _, err := codexSDKCommand(ctx, s.codex.sdk, cwd, environment, args...); err != nil {
			return nil, err
		}
	}
	inventory, err := codexSDKCommand(ctx, s.codex.sdk, cwd, environment, "plugin", "list", "--json")
	if err != nil {
		return nil, err
	}
	stage.cache, err = codexStageInventory(inventory, stage.config, stage.source, payload.Version)
	if err != nil {
		return nil, err
	}
	if err := codexReadStagePackage(ctx, stage, payload); err != nil {
		return nil, err
	}
	raw, err := codexReadStageInput(ctx, store, "codex/config.toml", codexintegration.MaxConfigBytes)
	if err != nil {
		return nil, err
	}
	managed, _, err := codexintegration.SplitNativeConfig(raw)
	wanted, wantErr := codexintegration.NativeConfigForSource(stage.source)
	if err != nil || wantErr != nil || !codexStageManagedConfigEqual(managed, wanted) {
		return nil, errors.New("Codex stage configuration does not select the exact enabled local plugin")
	}
	if err := lease.AcceptOutput(ctx, "codex/config.toml", raw); err != nil {
		return nil, fmt.Errorf("accept prepared Codex config: %w", err)
	}
	if err := s.checkRoots(ctx, true); err != nil {
		return nil, err
	}
	if err := s.checkCodexSDK(ctx); err != nil {
		return nil, err
	}
	if err := lease.Check(ctx); err != nil {
		return nil, err
	}
	// Only the checked package/projection and SDK version are consumed by the
	// installer. Stop and consume the private stage before target publication;
	// a cleanup error therefore cannot be hidden behind a committed unit.
	if err := stage.close(); err != nil {
		return nil, err
	}
	return stage, nil
}

// Failure paths can have complete valid SDK outputs even when a later JSON
// inventory response is unavailable. Validate only the exact anticipated
// package/config leaves; extra or modified files remain unknown and retained.
func (s *codexStage) acceptKnownOutputs(ctx context.Context, payload codexintegration.Package) error {
	if err := s.lease.Check(ctx); err != nil {
		return err
	}
	expectedCache := filepath.Join(s.config, "plugins/cache", codexintegration.MarketplaceID, "tenetora", payload.Version)
	if _, err := os.Lstat(expectedCache); err == nil {
		s.cache = expectedCache
		if err := codexReadStagePackage(ctx, s, payload); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	raw, err := codexReadStageInput(ctx, s.lease.Store(), "codex/config.toml", codexintegration.MaxConfigBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	managed, foreign, err := codexintegration.SplitNativeConfig(raw)
	_, emptyForeign, emptyErr := codexintegration.SplitNativeConfig(nil)
	if err != nil || emptyErr != nil || foreign != emptyForeign {
		return errors.Join(ErrConflict, err)
	}
	wanted, err := codexintegration.NativeConfigForSource(s.source)
	if err != nil || !codexStageManagedConfigEqual(managed, wanted) {
		return errors.Join(ErrConflict, err)
	}
	return s.lease.AcceptOutput(ctx, "codex/config.toml", raw)
}

func prepareCodexSDKOutputs(ctx context.Context, lease *safeio.PrivateTemp, source string, payload codexintegration.Package) error {
	wanted, err := codexintegration.NativeConfigForSource(source)
	if err != nil {
		return err
	}
	config, err := codexintegration.MergeNativeConfig(nil, wanted)
	if err != nil {
		return err
	}
	outputs := map[string][]byte{"codex/config.toml": config}
	for name, raw := range payload.Files {
		outputs[filepath.ToSlash(filepath.Join("codex/plugins/cache", codexintegration.MarketplaceID, "tenetora", payload.Version, name))] = raw
	}
	for path, raw := range outputs {
		mode := fs.FileMode(0644)
		if path == "codex/config.toml" || runtime.GOOS == "windows" {
			mode = 0600
		}
		if err := lease.Store().PublishModeContext(ctx, path, raw, mode); err != nil {
			return fmt.Errorf("Codex SDK prepared output %s (mode %#o): %w", path, mode, err)
		}
	}
	return nil
}

func sdkString(fields map[string]json.RawMessage, name string) string {
	var value string
	_ = json.Unmarshal(fields[name], &value)
	return value
}

// The actual Windows SDK can report an extended spelling of the same local
// directory. Normalize only ordinary drive/UNC spellings, still rejecting
// redirected components through the shared path reader. This compares SDK
// metadata; the original stage lease and complete package checks remain held.
func codexStagePathEqual(actual, expected string) bool {
	if runtime.GOOS != "windows" {
		return actual == expected
	}
	ordinary := func(value string) string {
		if strings.HasPrefix(value, `\\?\UNC\`) {
			return `\\` + strings.TrimPrefix(value, `\\?\UNC\`)
		}
		if strings.HasPrefix(value, `\\?\`) && len(value) >= 7 && value[5] == ':' && value[6] == '\\' {
			return value[4:]
		}
		return value
	}
	actual, expected = ordinary(actual), ordinary(expected)
	if !filepath.IsAbs(actual) || !filepath.IsAbs(expected) {
		return false
	}
	a, err := installregistry.NormalizePath(actual, "")
	if err != nil {
		return false
	}
	b, err := installregistry.NormalizePath(expected, "")
	return err == nil && strings.EqualFold(a, b)
}

func codexStageManagedConfigEqual(actual, expected []byte) bool {
	if runtime.GOOS != "windows" {
		return bytes.Equal(actual, expected)
	}
	var a, b struct {
		Format string                     `json:"format"`
		Data   map[string]json.RawMessage `json:"data"`
	}
	if strictjson.Decode(actual, &a) != nil || strictjson.Decode(expected, &b) != nil {
		return false
	}
	if !codexStagePathEqual(sdkString(a.Data, "source"), sdkString(b.Data, "source")) {
		return false
	}
	a.Data["source"] = b.Data["source"]
	normalized, err := json.Marshal(a)
	return err == nil && bytes.Equal(normalized, expected)
}

func codexStageInventory(raw []byte, home, source, version string) (string, error) {
	var inventory map[string]json.RawMessage
	var installedRows []map[string]json.RawMessage
	if strictjson.Decode(raw, &inventory) != nil || inventory == nil || json.Unmarshal(inventory["installed"], &installedRows) != nil || installedRows == nil {
		return "", &codexSDKMetadataFailure{"Codex SDK does not provide its expected installed plugin list"}
	}
	if len(installedRows) != 1 {
		return "", errors.New("Codex stage plugin inventory is missing or ambiguous")
	}
	row := installedRows[0]
	var enabled, installed bool
	var pluginSource, marketSource map[string]json.RawMessage
	if sdkString(row, "pluginId") != codexintegration.PluginID || sdkString(row, "name") != "tenetora" || sdkString(row, "marketplaceName") != codexintegration.MarketplaceID || sdkString(row, "version") != version || json.Unmarshal(row["enabled"], &enabled) != nil || !enabled || json.Unmarshal(row["installed"], &installed) != nil || !installed || json.Unmarshal(row["source"], &pluginSource) != nil || json.Unmarshal(row["marketplaceSource"], &marketSource) != nil || sdkString(pluginSource, "source") != "local" || !codexStagePathEqual(sdkString(pluginSource, "path"), source) || sdkString(marketSource, "sourceType") != "local" || !codexStagePathEqual(sdkString(marketSource, "source"), source) {
		return "", errors.New("Codex stage did not confirm the exact installed enabled local plugin")
	}
	expected := filepath.Join(home, "plugins/cache", codexintegration.MarketplaceID, "tenetora", version)
	canonical, err := filepath.EvalSymlinks(expected)
	if err != nil || canonical != expected {
		return "", errors.New("Codex stage cache is outside the verified local-package location")
	}
	return expected, nil
}

func codexReadStagePackage(ctx context.Context, stage *codexStage, payload codexintegration.Package) error {
	root := stage.cache
	cache, err := safeio.Open(root)
	if err != nil {
		return err
	}
	defer cache.Close()
	selectedRoot, err := cache.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return err
	}
	defer selectedRoot.Close()
	count := 0
	err = filepath.WalkDir(root, func(absolute string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrConflict
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, absolute)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		expected, present := payload.Files[name]
		if !present || !entry.Type().IsRegular() {
			return errors.New("Codex stage cache contains an unexpected resource")
		}
		if err := selectedRoot.CheckDirectory(ctx, cache, "."); err != nil {
			return err
		}
		raw, err := codexReadStageInput(ctx, cache, name, maxFileBytes)
		if err != nil || !bytes.Equal(raw, expected) {
			return errors.New("Codex stage cache differs from the verified producer")
		}
		count++
		return nil
	})
	if err != nil {
		return err
	}
	if count != 21 {
		return errors.New("Codex stage cache resource inventory is incomplete")
	}
	for name, raw := range payload.Files {
		absolute := filepath.Join(root, filepath.FromSlash(name))
		relative, err := filepath.Rel(stage.root, absolute)
		if err != nil || !filepath.IsLocal(relative) {
			return ErrConflict
		}
		if err := stage.lease.AcceptOutput(ctx, filepath.ToSlash(relative), raw); err != nil {
			return fmt.Errorf("accept prepared Codex cache %s: %w", name, err)
		}
	}
	return selectedRoot.CheckDirectory(ctx, cache, ".")
}

// SDK-created outputs are observations inside the sealed temporary namespace,
// not private publication witnesses. Retain their full native input version
// across byte consumption without interpreting displayed Go modes as a DACL.
func codexReadStageInput(ctx context.Context, store *safeio.Store, name string, limit int64) ([]byte, error) {
	raw, input, err := store.SelectInput(ctx, name, limit, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	if err := input.Check(ctx, store, name); err != nil {
		return nil, err
	}
	return raw, nil
}

package installunit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/zcodeintegration"
)

func zcodeGlobal(tool, scope string) bool { return tool == "zcode" && scope == "global" }

type zcodeInput struct {
	missingCache bool
	spec         *zcodeSpec
	documents    []*zcodeDocumentInput
	wanted       map[string][]byte
	verified     bool
	loaded       bool
	inventory    zcodeintegration.Inventory
	sdk          string
	sdkStore     *safeio.Store
	sdkInput     *safeio.MetadataVersion
	sdkLeaf      string
	cacheBase    string
	configPath   string
	transfer     *zcodeTransfer
	profilePeer  *zcodeTransfer
	generation   string
}

func (z *zcodeInput) packageBase() string {
	if z.generation != "" {
		return filepath.Join(z.cacheBase, ".tenetora-generations", z.generation)
	}
	return z.cacheBase
}

func zcodeContract() error {
	if _, _, err := tenetora.PlatformResource(); err != nil {
		return err
	}
	var doc struct {
		Schema    int                                   `json:"schema_version"`
		Platforms map[string]map[string]json.RawMessage `json:"platforms"`
	}
	if strictjson.Decode(tenetora.PlatformContractBytes(), &doc) != nil {
		return ErrConflict
	}
	var installer, maximum string
	if json.Unmarshal(doc.Platforms["zcode"]["installer"], &installer) != nil || json.Unmarshal(doc.Platforms["zcode"]["maximum_capability"], &maximum) != nil || installer != "zcode-native" || maximum != "ACTIVE" {
		return ErrUnsupported
	}
	return nil
}

func selectedZcodeHome(o Options) string {
	if home := environmentstatus.SDKEnvironmentValue(o.Environment, "ZCODE_STORAGE_DIR"); home != "" {
		return home
	}
	if home := environmentstatus.SDKEnvironmentValue(o.Environment, "ZCODE_HOME"); home != "" {
		return home
	}
	return filepath.Join(o.Homes.UserHome, ".zcode")
}

func zcodeSDKExecutable(environment map[string]string) string {
	selected := environmentstatus.ResolveSDKExecutable("zcode", environment)
	if selected == "" {
		return ""
	}
	canonical, err := filepath.EvalSymlinks(selected)
	if err != nil {
		return ""
	}
	if info, err := os.Stat(canonical); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	absolute, err := filepath.Abs(canonical)
	if err != nil {
		return ""
	}
	return absolute
}

func selectZcodePolicy(ctx context.Context, o Options) (*zcodeInput, error) {
	home, err := installregistry.NormalizePath(selectedZcodeHome(o), o.Homes.UserHome)
	if err != nil {
		return nil, err
	}
	actualConfig := filepath.Join(o.Homes.UserHome, ".zcode/cli/config.json")
	if explicit := environmentstatus.SDKEnvironmentValue(o.Environment, "ZCODE_CONFIG"); explicit != "" {
		config, err := installregistry.NormalizePath(explicit, o.Homes.UserHome)
		if err != nil || config != actualConfig {
			return nil, fmt.Errorf("ZCode SDK does not read this external config override; current files preserved: %w", ErrUnsupported)
		}
	}
	cache := filepath.Join(home, "cli/plugins/cache")
	if explicit := environmentstatus.SDKEnvironmentValue(o.Environment, "ZCODE_PLUGIN_HOME"); explicit != "" {
		cache, err = installregistry.NormalizePath(explicit, o.Homes.UserHome)
		if err != nil || cache == filepath.Dir(cache) || cache == home {
			return nil, fmt.Errorf("ZCode cache override is invalid; current files preserved: %w", ErrConflict)
		}
	}
	input := &zcodeInput{cacheBase: cache, configPath: actualConfig, sdk: zcodeSDKExecutable(o.Environment)}
	if input.sdk == "" {
		return input, nil // original native file/registry install does not require CLI
	}
	input.sdkStore, err = safeio.Open(filepath.Dir(input.sdk))
	if err != nil {
		return nil, err
	}
	input.sdkLeaf = filepath.Base(input.sdk)
	input.sdkInput, err = input.sdkStore.SelectMetadata(ctx, input.sdkLeaf, safeio.MetadataObserve)
	if err != nil {
		input.close()
		return nil, err
	}
	return input, nil
}

func (s *selected) checkZcodeNativePeers(ctx context.Context) error {
	if !zcodeGlobal(s.options.Tool, s.options.Scope) {
		return nil
	}
	if _, err := s.home.EntryKind(s.operationPath); err == nil || errors.Is(err, safeio.ErrFixedPending) {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	cache, err := filepath.Rel(s.target.Path(), s.zcode.packageBase())
	if err != nil {
		return err
	}
	if err := s.requireEmptyZcodeNativeTree(ctx, path.Join(filepath.ToSlash(cache), "tenetora-local/tenetora")); err != nil {
		return err
	}
	for kind, name := range s.zcodeDocumentNames() {
		raw, version, err := s.target.SelectInput(ctx, name, zcodeintegration.MaxMetadataBytes, safeio.InputAuthored)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		managed, _, splitErr := zcodeintegration.SplitMetadata(kind, raw)
		checkErr := version.Check(ctx, s.target, name)
		_ = version.Close()
		var projection struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if splitErr != nil || checkErr != nil || json.Unmarshal(managed, &projection) != nil || len(projection.Data) != 0 && !s.transferPeer(kind, managed) {
			return errors.Join(ErrConflict, splitErr, checkErr)
		}
	}
	return nil
}

func (s *selected) validateZcodePolicy(ctx context.Context) error {
	current, err := selectZcodePolicy(ctx, s.options)
	if err != nil {
		return err
	}
	defer current.close()
	if s.zcode == nil || current.cacheBase != s.zcode.cacheBase || current.configPath != s.zcode.configPath || current.sdk != s.zcode.sdk {
		return ErrConflict
	}
	return s.checkZcodeNativePeers(ctx)
}

func (s *selected) checkZcodeSDK(ctx context.Context) error {
	if s.zcode == nil || s.zcode.sdk == "" {
		return ctx.Err()
	}
	if zcodeSDKExecutable(s.options.Environment) != s.zcode.sdk || s.zcode.sdkStore == nil || s.zcode.sdkInput == nil {
		return ErrConflict
	}
	return s.zcode.sdkInput.Check(ctx, s.zcode.sdkStore, s.zcode.sdkLeaf)
}

// One existing file store can cover the explicitly selected storage, actual
// SDK user-config and cache paths. This does not widen the resource allowlist:
// each publication/proof still names only its selected package/documents.
func zcodeStoreParent(ctx context.Context, o Options) (string, error) {
	input, err := selectZcodePolicy(ctx, o)
	if err != nil {
		return "", err
	}
	defer input.close()
	parent := filepath.Dir(o.TargetRoot)
	for _, selected := range []string{filepath.Dir(input.configPath), input.cacheBase} {
		for {
			relative, err := filepath.Rel(parent, selected)
			if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				break
			}
			next := filepath.Dir(parent)
			if next == parent {
				return "", fmt.Errorf("ZCode selected paths require different filesystem volumes: %w", ErrUnsupported)
			}
			parent = next
		}
	}
	return parent, nil
}

func (s *selected) zcodeFeedback(result *Result) {
	if s.zcode == nil {
		return
	}
	result.Capability = "ACTIVE"
	result.PluginState, result.RegistrationState, result.ActivationState = "unknown", "unknown", "unknown"
	result.RuntimeActivation, result.HostAssociation = "unknown", "not-observed"
	if s.zcode.verified {
		result.PluginState, result.RegistrationState, result.ActivationState = "configured-native", "present", "configured"
		result.DeclaredHookCount = 8
	}
	if s.zcode.loaded {
		result.PluginState, result.ActivationState, result.RuntimeActivation = "present", "enabled", "active"
		result.SupportedHookCount = s.zcode.inventory.Supported
		result.UnsupportedHookEvents = append([]string(nil), s.zcode.inventory.Unsupported...)
		if s.zcode.inventory.Partial {
			result.Capability, result.RuntimeActivation = "ACTIVE_PARTIAL", "active-partial"
		}
	}
}

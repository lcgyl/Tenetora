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
	"runtime"
	"slices"

	"github.com/lcgyl/tenetora/internal/codexintegration"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func codexGlobal(tool, scope string) bool { return tool == "codex" && scope == "global" }

type codexInput struct {
	mode, reason, sdk string
	spec              *codexSpec
	document          *codexDocumentInput
	wanted            []byte
	stage             *codexStage
	verified, trusted bool
	disabled          bool
	sdkStore          *safeio.Store
	sdkInput          *safeio.MetadataVersion
	sdkLeaf           string
}

func validateCodexHooksRequest(o Options) error {
	if o.Tool != "codex" {
		return nil
	}
	policy := o.CodexHooks
	if policy == "" {
		policy = "auto"
	}
	if !slices.Contains([]string{"auto", "native", "project", "off"}, policy) {
		return ErrConflict
	}

	return nil
}

func codexSDKExecutable(environment map[string]string) string {
	chosen := environmentstatus.ResolveSDKExecutable("codex", environment)
	if chosen == "" {
		return ""
	}
	selected, err := filepath.EvalSymlinks(chosen)
	if err != nil {
		return ""
	}
	info, err := os.Stat(selected)
	if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
		return ""
	}
	absolute, err := filepath.Abs(selected)
	if err != nil {
		return ""
	}
	return absolute
}

func selectCodexPolicy(ctx context.Context, o Options) (*codexInput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	policy := o.CodexHooks
	if policy == "" {
		policy = "auto"
	}
	if err := validateCodexHooksRequest(o); err != nil {
		return nil, err
	}
	if policy == "project" {
		expected, err := filepath.Abs(filepath.Join(o.Homes.UserHome, ".tenetora"))
		if err != nil || expected != o.Homes.RuntimeHome {
			return nil, fmt.Errorf("Codex project fallback requires the default ~/.tenetora stable runtime home: %w", ErrConflict)
		}
	}
	input := &codexInput{mode: "skills-only", reason: "cli-unavailable"}
	if policy == "off" {
		input.reason = "disabled-by-policy"
	} else if environmentstatus.SDKEnvironmentValue(o.Environment, "TENETORA_NATIVE_PLUGINS") == "0" {
		input.reason = "disabled-by-policy"
	} else if input.sdk = codexSDKExecutable(o.Environment); input.sdk != "" {
		input.mode, input.reason = "native", "available"
		store, err := safeio.Open(filepath.Dir(input.sdk))
		if err != nil {
			return nil, err
		}
		input.sdkStore, input.sdkLeaf = store, filepath.Base(input.sdk)
		input.sdkInput, err = store.SelectMetadata(ctx, input.sdkLeaf, safeio.MetadataObserve)
		if err != nil {
			input.close()
			return nil, err
		}
		facts, err := input.sdkInput.Facts()
		if err != nil || facts.Kind != "file" || runtime.GOOS != "windows" && facts.Mode.Perm()&0111 == 0 {
			input.close()
			return nil, ErrConflict
		}
	}
	if policy == "project" {
		if input.sdk == "" {
			input.close()
			return nil, fmt.Errorf("restore Codex CLI and hooks/list before project fallback: %w", ErrConflict)
		}
		input.mode, input.reason = "project-fallback", "available"
	}
	if o.codexProjectMode == "native" && input.mode != "native" {
		input.close()
		return nil, fmt.Errorf("canonical Codex project owner requires an available native SDK for reverse migration: %w", ErrConflict)
	}
	if input.mode == "skills-only" && o.RequireFull {
		return nil, fmt.Errorf("Codex native capability is unavailable; require-full prevents skills-only writes: %w", ErrConflict)
	}
	return input, nil
}

func (s *selected) validateCodexPolicy(ctx context.Context) error {
	current, err := selectCodexPolicy(ctx, s.options)
	if err != nil {
		return err
	}
	defer current.close()
	if s.codex == nil || current.mode != s.codex.mode || current.reason != s.codex.reason || current.sdk != s.codex.sdk {
		return ErrConflict
	}
	return s.checkCodexNativePeers(ctx)
}

func (s *selected) checkCodexSDK(ctx context.Context) error {
	if s.codex == nil || s.codex.mode != "native" && s.codex.mode != "project-fallback" {
		return nil
	}
	if s.codex.sdkStore == nil || s.codex.sdkInput == nil {
		return ErrConflict
	}
	return s.codex.sdkInput.Check(ctx, s.codex.sdkStore, s.codex.sdkLeaf)
}

func (s *selected) checkCodexNativePeers(ctx context.Context) error {
	if s.codexProject != nil {
		return nil
	}
	if !codexGlobal(s.options.Tool, s.options.Scope) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cache := path.Join(s.binding.Target, "plugins/cache", codexintegration.MarketplaceID, "tenetora")
	if s.codex != nil && s.codex.mode == "native" {
		_, controllerErr := s.home.EntryKind(s.operationPath)
		if controllerErr == nil || errors.Is(controllerErr, safeio.ErrFixedPending) {
			return nil
		}
		if !errors.Is(controllerErr, fs.ErrNotExist) {
			return controllerErr
		}
		for _, root := range []string{cache, path.Join(s.binding.Target, ".tenetora-go", s.binding.UnitID, "sources")} {
			if err := s.requireEmptyCodexNativeTree(ctx, root); err != nil {
				return err
			}
		}
		return s.checkCodexUnownedConfig(ctx)
	}
	if _, err := s.target.EntryKind(cache); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("Codex existing native cache requires ownership and SDK review; resources preserved: %w", ErrConflict)
	}
	return s.checkCodexUnownedConfig(ctx)
}

func (s *selected) checkCodexUnownedConfig(ctx context.Context) error {
	name := path.Join(s.binding.Target, "config.toml")
	raw, version, err := s.target.SelectInput(ctx, name, codexintegration.MaxConfigBytes, safeio.InputAuthored)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer version.Close()
	managed, _, err := codexintegration.SplitNativeConfig(raw)
	if err != nil {
		return err
	}
	var projection struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(managed, &projection) != nil || len(projection.Data) != 0 {
		return fmt.Errorf("Codex existing native registration cannot be implicitly changed to skills-only; resources preserved: %w", ErrConflict)
	}
	return version.Check(ctx, s.target, name)
}

func (s *selected) codexFeedback(result *Result) {
	if s.codex == nil {
		return
	}
	if s.codex.mode == "skills-only" {
		result.Capability = "SKILLS_ONLY"
		result.PluginState, result.RegistrationState, result.ActivationState = s.codex.reason, "not-queried", "deferred"
		result.RuntimeActivation, result.HostAssociation = "inactive", "not-observed"
		return
	}
	result.Capability = "ACTIVE"
	result.HookMode = "native-plugin"
	result.PluginState, result.RegistrationState, result.ActivationState = "unknown", "unknown", "unknown"
	result.OfficialMarketplaceRepaired = result.OperationCommitted && result.Durable && result.Postflight == "pass" &&
		s.codex.document != nil && s.codex.document.official != nil
	if s.codex.verified {
		result.PluginState, result.RegistrationState = "present", "present"
		result.HostAssociation = "not-observed"
		result.ActivationState, result.RuntimeActivation = "trust-required", "pending-trust"
		if s.codex.disabled {
			result.Capability, result.ActivationState, result.RuntimeActivation = "SKILLS_ONLY", "disabled", "inactive"
		} else if s.codex.trusted {
			result.ActivationState, result.RuntimeActivation = "enabled", "active"
		}
	}
}

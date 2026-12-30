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

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func claudeGlobal(tool, scope string) bool { return tool == "claude" && scope == "global" }

// ErrClaudeSDKRequired identifies an existing native cache that needs Claude
// Code before Tenetora can inspect or update it.
var ErrClaudeSDKRequired = fmt.Errorf("Claude Code is unavailable while an existing native plugin cache requires inspection: %w", ErrConflict)

type claudeInput struct {
	mode, sdk, reason string
	command           string
	spec              *claudeSpec
	documents         []*claudeDocumentInput
	wanted            map[string][]byte
	stage             *claudeStage
	verified          bool
	association       string
	sdkStore          *safeio.Store
	sdkInput          *safeio.MetadataVersion
	sdkLeaf           string
}

func claudeContract() error {
	return nativeMarketplaceContract("claude")
}

func nativeMarketplaceContract(tool string) error {
	if _, _, err := tenetora.PlatformResource(); err != nil {
		return err
	}
	var doc struct {
		Schema    int                        `json:"schema_version"`
		Platforms map[string]json.RawMessage `json:"platforms"`
	}
	if err := strictjson.Decode(tenetora.PlatformContractBytes(), &doc); err != nil {
		return err
	}
	var entry map[string]json.RawMessage
	if err := strictjson.Decode(doc.Platforms[tool], &entry); err != nil {
		return err
	}
	var installer, maximum string
	if err := strictjson.Decode(entry["installer"], &installer); err != nil {
		return err
	}
	if err := strictjson.Decode(entry["maximum_capability"], &maximum); err != nil {
		return err
	}
	if installer != "native-marketplace" || maximum != "ACTIVE" {
		return ErrUnsupported
	}
	return nil
}
func claudeSDKLocator(env map[string]string) (string, string) {
	for _, name := range []string{"claude", "claude-code"} {
		candidate := environmentstatus.ResolveSDKExecutable(name, env)
		if candidate == "" {
			continue
		}
		selected, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		info, err := os.Stat(selected)
		if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0111 != 0) {
			absolute, err := filepath.Abs(selected)
			if err == nil {
				return name, absolute
			}
		}
	}
	return "", ""
}

func claudeExecutable(env map[string]string) string {
	_, binary := claudeSDKLocator(env)
	return binary
}

func selectClaudePolicy(ctx context.Context, o Options) (*claudeInput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	input := &claudeInput{mode: "skills-only", reason: "cli-unavailable"}
	input.command, input.sdk = claudeSDKLocator(o.Environment)
	if environmentstatus.SDKEnvironmentValue(o.Environment, "TENETORA_NATIVE_PLUGINS") == "0" {
		input.reason = "disabled-by-policy"
	} else if input.sdk != "" {
		input.mode, input.reason = "native", "available"
		store, err := safeio.Open(filepath.Dir(input.sdk))
		if err != nil {
			return nil, err
		}
		input.sdkStore = store
		input.sdkLeaf = filepath.Base(input.sdk)
		input.sdkInput, err = store.SelectMetadata(ctx, input.sdkLeaf, safeio.MetadataObserve)
		if err != nil {
			_ = store.Close()
			return nil, err
		}
		facts, err := input.sdkInput.Facts()
		if err != nil || facts.Kind != "file" || runtime.GOOS != "windows" && facts.Mode.Perm()&0111 == 0 {
			input.close()
			return nil, ErrConflict
		}
		return input, nil
	}
	if o.RequireFull {
		return nil, fmt.Errorf("Claude native capability is unavailable; require-full prevents skills-only writes: %w", ErrConflict)
	}
	return input, nil
}
func (s *selected) validateClaudePolicy(ctx context.Context) error {
	current, err := selectClaudePolicy(ctx, s.options)
	if err != nil {
		return err
	}
	defer current.close()

	if s.claude == nil || current.mode != s.claude.mode || current.sdk != s.claude.sdk || current.reason != s.claude.reason {
		return ErrConflict
	}
	return s.checkClaudeNativePeers(ctx)
}
func (s *selected) checkClaudeNativePeers(ctx context.Context) error {
	if !claudeGlobal(s.options.Tool, s.options.Scope) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The missing-SDK fallback cannot review or overwrite an existing native
	// cache. Other marketplaces and ordinary user settings remain untouched.
	if s.claude != nil && s.claude.mode == "native" {
		_, controllerErr := s.home.EntryKind(s.operationPath)
		if controllerErr == nil || errors.Is(controllerErr, safeio.ErrFixedPending) {
			return nil
		}
		if !errors.Is(controllerErr, fs.ErrNotExist) {
			return controllerErr
		}
		if err := s.requireEmptyNativeTree(ctx, path.Join(s.binding.Target, "plugins/cache", claudeMetadataMarket, "tenetora")); err != nil {
			return err
		}
		return s.requireEmptyNativeTree(ctx, path.Join(s.binding.Target, ".tenetora-go", s.binding.UnitID, "sources"))
	}
	name := path.Join(s.binding.Target, "plugins/cache/tenetora-local/tenetora")
	mode, err := s.target.EntryKind(name)
	if err == nil && mode.IsDir() && s.claude != nil && s.claude.reason == "cli-unavailable" {
		return ErrClaudeSDKRequired
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("Claude native cache requires ownership/SDK review; existing resources preserved: %w", ErrConflict)
	}
	return nil
}
func (s *selected) claudeFeedback(result *Result) {
	if s.claude == nil {
		return
	}
	if s.claude.mode == "native" {
		result.Capability = "ACTIVE"
		result.PluginState, result.RegistrationState, result.ActivationState = "unknown", "unknown", "unknown"
		if s.claude.verified {
			result.PluginState, result.RegistrationState, result.ActivationState = "present", "present", "enabled"
			result.RuntimeActivation = "active"
			result.HostAssociation = s.claude.association
		}
		return
	}
	result.Capability = "SKILLS_ONLY"
	result.PluginState, result.RegistrationState, result.ActivationState = s.claude.reason, "not-queried", "deferred"
	result.RuntimeActivation, result.HostAssociation = "inactive", "not-observed"
}

func (s *selected) checkClaudeSDK(ctx context.Context) error {
	if s.claude == nil || s.claude.mode != "native" {
		return nil
	}
	if s.claude.sdkStore == nil || s.claude.sdkInput == nil {
		return ErrConflict
	}
	return s.claude.sdkInput.Check(ctx, s.claude.sdkStore, s.claude.sdkLeaf)
}

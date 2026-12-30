package installunit

import (
	"encoding/json"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func supportedLifecycleScope(tool, scope string) bool {
	return tool == "agents" && (scope == "global" || scope == "project") || (tool == "codex" || tool == "claude" || tool == "zcode") && scope == "project"
}

func runtimeAdapter(tool string) bool { return tool == "opencode" || tool == "pi" || tool == "cursor" }
func nativeGlobal(tool, scope string) bool {
	return claudeGlobal(tool, scope) || codexGlobal(tool, scope) || zcodeGlobal(tool, scope) || dshUnitScope(tool, scope)
}
func supportedUnitScope(tool, scope string) bool {
	return supportedLifecycleScope(tool, scope) || nativeGlobal(tool, scope) || runtimeAdapter(tool) && (scope == "global" || scope == "project")
}
func unitContract(tool, scope string) error {
	if dshUnitScope(tool, scope) {
		return dshContract()
	}
	if zcodeGlobal(tool, scope) {
		return zcodeContract()
	}
	if codexGlobal(tool, scope) {
		return nativeMarketplaceContract("codex")
	}
	if claudeGlobal(tool, scope) {
		return claudeContract()
	}
	if !runtimeAdapter(tool) {
		return lifecycleContract(tool, scope)
	}
	if !supportedUnitScope(tool, scope) {
		return ErrUnsupported
	}
	if _, _, err := tenetora.PlatformResource(); err != nil {
		return err
	}
	var data map[string]json.RawMessage
	if err := strictjson.Decode(tenetora.PlatformContractBytes(), &data); err != nil {
		return err
	}
	var platforms map[string]json.RawMessage
	if err := strictjson.Decode(data["platforms"], &platforms); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(platforms[tool], &fields); err != nil {
		return err
	}
	var installer, maximum string
	if err := strictjson.Decode(fields["installer"], &installer); err != nil {
		return err
	}
	if err := strictjson.Decode(fields["maximum_capability"], &maximum); err != nil {
		return err
	}
	want := "ACTIVE_PARTIAL"
	if tool == "cursor" {
		want = "ACTIVE"
	}
	if installer != "runtime-adapter" || maximum != want {
		return ErrUnsupported
	}
	return nil
}

// Validate the original platform descriptor before selecting the existing
// project skills-only surface. This is not a native-plugin disable/approval.
func lifecycleContract(tool, scope string) error {
	if !supportedLifecycleScope(tool, scope) {
		return ErrUnsupported
	}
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
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(doc.Platforms[tool], &fields); err != nil {
		return err
	}
	var installer, maximum string
	if err := strictjson.Decode(fields["installer"], &installer); err != nil {
		return err
	}
	if err := strictjson.Decode(fields["maximum_capability"], &maximum); err != nil {
		return err
	}
	if tool == "agents" && installer == "skills" && maximum == "SKILLS_ONLY" {
		return nil
	}
	if scope == "project" && maximum == "ACTIVE" && (installer == "native-marketplace" && (tool == "codex" || tool == "claude") || installer == "zcode-native" && tool == "zcode") {
		return nil
	}
	return ErrUnsupported
}

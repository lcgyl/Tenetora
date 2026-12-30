// Package codexintegration materializes Codex resources for a verified native
// runtime. It never installs, enables, trusts or executes a host integration.
package codexintegration

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

//go:embed templates/plugin.json templates/marketplace.json
var templates embed.FS

const PluginID = "tenetora@tenetora-local"

type Definition struct {
	Event, Mode, Matcher, Command, CommandWindows, StatusMessage string
	Timeout                                                      int
}
type Package struct {
	Version, OS, RuntimeHome, RuntimeManifestSHA256, RuntimeSourceSHA256, DefinitionSHA256 string
	PluginJSON, MarketplaceJSON, HooksJSON                                                 []byte
	Definitions                                                                            []Definition
	Files                                                                                  map[string][]byte
}

func contentSHA(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func encode(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// ExpectedDefinitions renders a target contract, not an installed capability.
// Materialize takes OS/version only from the inspected runtime; a caller using
// this pure renderer for another OS has produced a fixture, not an install.
func ExpectedDefinitions(home, osName string) ([]Definition, error) {
	if !filepath.IsAbs(home) || strings.ContainsAny(home, "\x00\r\n\"`$%") {
		return nil, errors.New("Codex runtime locator is not an unambiguous absolute path")
	}
	if osName != "darwin" && osName != "linux" && osName != "windows" {
		return nil, errors.New("unknown Codex runtime platform")
	}
	posix := filepath.ToSlash(filepath.Join(home, "bin/tenetora"))
	windows := strings.ReplaceAll(filepath.ToSlash(filepath.Join(home, "bin/tenetora.exe")), "/", "\\")
	definitions := []Definition{
		{Event: "SessionStart", Mode: "session-start", Matcher: "startup|resume|clear|compact", Timeout: 10, StatusMessage: "Tenetora context"},
		{Event: "UserPromptSubmit", Mode: "user-prompt-submit", Timeout: 20, StatusMessage: "Tenetora routing"},
		{Event: "PreToolUse", Mode: "pre-tool-commit", Matcher: "Bash", Timeout: 30, StatusMessage: "Tenetora commit guard"},
		{Event: "SubagentStart", Mode: "subagent-start", Timeout: 10, StatusMessage: "Tenetora subagent"},
		{Event: "SubagentStop", Mode: "subagent-stop", Timeout: 10, StatusMessage: "Tenetora subagent result"},
		{Event: "Stop", Mode: "stop", Timeout: 10, StatusMessage: "Tenetora session"},
	}
	for index := range definitions {
		d := &definitions[index]
		d.Command = "\"" + posix + "\" hook " + d.Mode + " --platform codex"
		d.CommandWindows = "\"" + windows + "\" hook " + d.Mode + " --platform codex"
	}
	return definitions, nil
}

func hooksDocument(definitions []Definition) ([]byte, error) {
	hooks := map[string]any{}
	for _, definition := range definitions {
		entry := map[string]any{"type": "command", "command": definition.Command, "commandWindows": definition.CommandWindows, "timeout": definition.Timeout, "statusMessage": definition.StatusMessage}
		group := map[string]any{"hooks": []any{entry}}
		if definition.Matcher != "" {
			group["matcher"] = definition.Matcher
		}
		hooks[definition.Event] = []any{group}
	}
	return encode(map[string]any{"description": "Tenetora runtime governance hooks for Codex", "hooks": hooks})
}

func packageFromIdentity(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	definitions, err := ExpectedDefinitions(home, osName)
	if err != nil {
		return Package{}, err
	}
	pluginRaw, _ := templates.ReadFile("templates/plugin.json")
	var plugin map[string]any
	if err := strictjson.Decode(pluginRaw, &plugin); err != nil {
		return Package{}, err
	}
	plugin["version"] = version
	pluginRaw, err = encode(plugin)
	if err != nil {
		return Package{}, err
	}
	marketplace, err := templates.ReadFile("templates/marketplace.json")
	if err != nil {
		return Package{}, err
	}
	hooks, err := hooksDocument(definitions)
	if err != nil {
		return Package{}, err
	}
	definitionRaw, _ := json.Marshal(definitions)
	value := Package{Version: version, OS: osName, RuntimeHome: home, RuntimeManifestSHA256: manifestSHA, RuntimeSourceSHA256: sourceSHA, DefinitionSHA256: contentSHA(definitionRaw), PluginJSON: pluginRaw, MarketplaceJSON: marketplace, HooksJSON: hooks, Definitions: definitions, Files: map[string][]byte{".codex-plugin/plugin.json": pluginRaw, ".agents/plugins/marketplace.json": marketplace, "hooks/hooks.json": hooks}}
	for _, name := range tenetora.LifecycleSkills() {
		instruction, err := tenetora.LifecycleInstruction(name)
		if err != nil {
			return Package{}, err
		}
		value.Files["skills/"+name+"/SKILL.md"] = instruction
		value.Files["skills/"+name+"/VERSION"] = []byte(version + "\n")
	}
	return value, nil
}

// ExpectedPackage is a pure resource inventory for a caller-supplied runtime
// identity. It does not validate that runtime, install/register a plugin or
// establish host trust; Materialize remains the verified producer boundary.
func ExpectedPackage(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	return packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
}

// Materialize reads the existing native ownership boundary and returns only
// bytes. Runtime-only ownership does not mean the plugin has been installed.
func Materialize(ctx context.Context, home string) (Package, error) {
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	var err error
	home, err = installregistry.NormalizePath(home, "")
	if err != nil {
		return Package{}, err
	}
	bundle, receipt, err := nativeinstall.Inspect(home)
	if err != nil {
		return Package{}, err
	}
	value, err := packageFromIdentity(home, bundle.Manifest.Version, bundle.Manifest.OS, receipt.ManifestSHA256, bundle.Manifest.SourceSHA256)
	if err != nil {
		return Package{}, err
	}
	// Read-only verification is a snapshot, not a filesystem transaction.
	// Reject observed source drift rather than deriving from a stale locator.
	current, currentReceipt, err := nativeinstall.Inspect(home)
	if err != nil || currentReceipt != receipt || current.ManifestSHA256 != bundle.ManifestSHA256 {
		return Package{}, errors.New("native runtime changed during Codex resource materialization")
	}
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	return value, nil
}

// ValidateResources validates the complete producer-owned resource set. It is
// a content comparison only; inventory trust remains the host's declaration.
func ValidateResources(home, version, osName, manifestSHA, sourceSHA string, plugin, marketplace, hooks []byte) error {
	expected, err := packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return err
	}
	for _, pair := range [][2][]byte{{plugin, expected.PluginJSON}, {marketplace, expected.MarketplaceJSON}, {hooks, expected.HooksJSON}} {
		var actualValue, expectedValue any
		if strictjson.Decode(pair[0], &actualValue) != nil || strictjson.Decode(pair[1], &expectedValue) != nil {
			return errors.New("Codex materialized resource is invalid")
		}
		actual, _ := json.Marshal(actualValue)
		want, _ := json.Marshal(expectedValue)
		if string(actual) != string(want) {
			return errors.New("Codex materialized resources differ from the native runtime contract")
		}
	}
	return nil
}

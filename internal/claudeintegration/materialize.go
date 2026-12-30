// Package claudeintegration renders Claude Code resources from a verified Go
// runtime. Rendering does not install a plugin, enable hooks, or grant trust.
package claudeintegration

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

//go:embed templates/*.json
var templates embed.FS

const PluginID = "tenetora@tenetora-local"

const (
	pluginFile      = ".claude-plugin/plugin.json"
	marketplaceFile = ".claude-plugin/marketplace.json"
	hooksFile       = "hooks/hooks-claude.json"
)

// HasPackageFile checks the logical payload inventory. It does not authenticate
// a runtime home, a package version, or a published file.
func HasPackageFile(name string) bool {
	switch name {
	case pluginFile, marketplaceFile, hooksFile:
		return true
	}
	for _, skill := range tenetora.LifecycleSkills() {
		base := "skills/" + skill + "/"
		if name == base+"SKILL.md" || name == base+"VERSION" {
			return true
		}
	}
	return false
}

// Definition retains each original Claude matcher and per-handler condition.
// Command and Args use Claude's exec form, including a real .exe on Windows.
// Claude does not implement Codex's commandWindows resource field.
type Definition struct {
	Event, Mode, Matcher, Condition, Command, StatusMessage string
	Args                                                    []string
	Timeout                                                 int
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

type templateCommand struct {
	Type, Command, If, StatusMessage string
	Timeout                          int
	Async                            bool
}
type templateGroup struct {
	Matcher string
	Hooks   []templateCommand
}
type hookTemplate struct {
	Description string
	Hooks       map[string][]templateGroup
}

// ExpectedDefinitions renders the frozen Claude integration contract without
// filesystem writes. A cross-platform render is a fixture, not a native run.
func ExpectedDefinitions(home, osName string) ([]Definition, error) {
	if osName != "darwin" && osName != "linux" && osName != "windows" {
		return nil, errors.New("unknown Claude runtime platform")
	}
	// This is a target renderer: POSIX target paths must not inherit the
	// build host's filepath.IsAbs semantics when tests run on Windows.
	absolute := strings.HasPrefix(home, "/")
	if osName == "windows" {
		absolute = len(home) >= 3 && ((home[0] >= 'A' && home[0] <= 'Z') || (home[0] >= 'a' && home[0] <= 'z')) && home[1] == ':' && (home[2] == '\\' || home[2] == '/') || strings.HasPrefix(home, `\\`)
	}
	if !absolute || strings.ContainsAny(home, "\x00\r\n") {
		return nil, errors.New("Claude runtime locator must be an unambiguous absolute path")
	}
	command := strings.TrimRight(filepath.ToSlash(home), "/") + "/bin/tenetora"
	if osName == "windows" {
		command = strings.ReplaceAll(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")+"/bin/tenetora.exe", "/", `\`)
	}
	raw, err := templates.ReadFile("templates/hooks.json")
	if err != nil {
		return nil, err
	}
	var template hookTemplate
	if err := strictjson.Decode(raw, &template); err != nil {
		return nil, err
	}
	definitions := []Definition{}
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "SubagentStart", "SubagentStop", "Stop"} {
		for _, group := range template.Hooks[event] {
			for _, entry := range group.Hooks {
				const prefix = `"${CLAUDE_PLUGIN_ROOT}/hooks/run-hook" `
				const suffix = " --platform claude"
				if entry.Type != "command" || entry.Async || !strings.HasPrefix(entry.Command, prefix) || !strings.HasSuffix(entry.Command, suffix) {
					return nil, errors.New("Claude template command is not a known native hook")
				}
				mode := strings.TrimSuffix(strings.TrimPrefix(entry.Command, prefix), suffix)
				definitions = append(definitions, Definition{Event: event, Mode: mode, Matcher: group.Matcher, Condition: entry.If, Command: command, Args: []string{"hook", mode, "--platform", "claude", "--sdk-input"}, Timeout: entry.Timeout, StatusMessage: entry.StatusMessage})
			}
		}
	}
	return definitions, nil
}

func hooksDocument(definitions []Definition) ([]byte, error) {
	hooks := map[string][]any{}
	for _, d := range definitions {
		entry := map[string]any{"type": "command", "command": d.Command, "args": d.Args, "async": false, "timeout": d.Timeout, "statusMessage": d.StatusMessage}
		if d.Condition != "" {
			entry["if"] = d.Condition
		}
		group := map[string]any{"hooks": []any{entry}}
		if d.Matcher != "" {
			group["matcher"] = d.Matcher
		}
		// Separate groups preserve the same matcher/handler conditions and
		// order without letting a condition leak into an adjacent handler.
		hooks[d.Event] = append(hooks[d.Event], group)
	}
	return encode(map[string]any{"description": "Tenetora runtime governance hooks for Claude Code", "hooks": hooks})
}

func packageFromIdentity(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	definitions, err := ExpectedDefinitions(home, osName)
	if err != nil {
		return Package{}, err
	}
	read := func(name string) (map[string]any, error) {
		raw, err := templates.ReadFile("templates/" + name)
		if err != nil {
			return nil, err
		}
		var value map[string]any
		if err := strictjson.Decode(raw, &value); err != nil {
			return nil, err
		}
		return value, nil
	}
	plugin, err := read("plugin.json")
	if err != nil {
		return Package{}, err
	}
	plugin["version"] = version
	pluginRaw, err := encode(plugin)
	if err != nil {
		return Package{}, err
	}
	marketplace, err := read("marketplace.json")
	if err != nil {
		return Package{}, err
	}
	entries, ok := marketplace["plugins"].([]any)
	if !ok || len(entries) != 1 {
		return Package{}, errors.New("Claude marketplace template is invalid")
	}
	entry, ok := entries[0].(map[string]any)
	if !ok {
		return Package{}, errors.New("Claude marketplace plugin entry is invalid")
	}
	entry["version"] = version
	marketRaw, err := encode(marketplace)
	if err != nil {
		return Package{}, err
	}
	hooks, err := hooksDocument(definitions)
	if err != nil {
		return Package{}, err
	}
	definitionRaw, _ := json.Marshal(definitions)
	value := Package{Version: version, OS: osName, RuntimeHome: home, RuntimeManifestSHA256: manifestSHA, RuntimeSourceSHA256: sourceSHA, DefinitionSHA256: contentSHA(definitionRaw), PluginJSON: pluginRaw, MarketplaceJSON: marketRaw, HooksJSON: hooks, Definitions: definitions, Files: map[string][]byte{pluginFile: pluginRaw, marketplaceFile: marketRaw, hooksFile: hooks}}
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

// Materialize is read-only and requires an intact native installation receipt.
// Plugin/cache ownership and activation must be assessed separately by a host
// consumer; matching generated bytes do not grant write/delete authority.
func Materialize(ctx context.Context, home string) (Package, error) {
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	home, err := installregistry.NormalizePath(home, "")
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
	current, currentReceipt, err := nativeinstall.Inspect(home)
	if err != nil || currentReceipt != receipt || current.ManifestSHA256 != bundle.ManifestSHA256 {
		return Package{}, errors.New("native runtime changed during Claude resource materialization")
	}
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	return value, nil
}

// ValidateResources compares only generated content, never host enablement or
// approval. Semantically equal JSON is accepted; duplicate keys are rejected.
func ValidateResources(home, version, osName, manifestSHA, sourceSHA string, plugin, marketplace, hooks []byte) error {
	expected, err := packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return err
	}
	for _, pair := range [][2][]byte{{plugin, expected.PluginJSON}, {marketplace, expected.MarketplaceJSON}, {hooks, expected.HooksJSON}} {
		var actualValue, expectedValue any
		if strictjson.Decode(pair[0], &actualValue) != nil || strictjson.Decode(pair[1], &expectedValue) != nil {
			return errors.New("Claude materialized resource is invalid")
		}
		actual, _ := json.Marshal(actualValue)
		want, _ := json.Marshal(expectedValue)
		if string(actual) != string(want) {
			return errors.New("Claude materialized resources differ from the native runtime contract")
		}
	}
	return nil
}

// ExpectedPackage renders the exact named Claude payload for an already bound
// identity. It performs no installation inspection and grants no ownership or
// activation. Install-unit recovery uses it only to check a sealed proposal;
// fresh installation must still use Materialize and retained source authority.
func ExpectedPackage(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	return packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
}

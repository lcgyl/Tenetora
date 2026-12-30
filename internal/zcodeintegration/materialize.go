// Package zcodeintegration renders the original user-scoped ZCode plugin and
// process hooks from a verified native Go runtime. It never installs, enables,
// approves or adopts ownership of a host integration.
package zcodeintegration

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

//go:embed templates/*.json
var templates embed.FS

const PluginID = "tenetora@tenetora-local"

type Definition struct {
	Event, Mode, Matcher, Command, StatusMessage, OnError string
	Args                                                  []string
	TimeoutMS                                             int
}
type Package struct {
	Version, OS, RuntimeHome, RuntimeManifestSHA256, RuntimeSourceSHA256, DefinitionSHA256 string
	PluginJSON, HooksJSON                                                                  []byte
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

func targetExecutable(home, osName string) (string, error) {
	if osName != "darwin" && osName != "linux" && osName != "windows" {
		return "", errors.New("unsupported ZCode runtime platform")
	}
	if home == "" || strings.ContainsAny(home, "\x00\r\n") {
		return "", errors.New("ZCode runtime locator is invalid")
	}
	for _, part := range strings.Split(strings.ReplaceAll(home, `\`, "/"), "/") {
		if part == ".." {
			return "", errors.New("ZCode runtime locator contains parent traversal")
		}
	}
	absolute := strings.HasPrefix(home, "/")
	if osName == "windows" {
		drive := len(home) >= 3 && ((home[0] >= 'a' && home[0] <= 'z') || (home[0] >= 'A' && home[0] <= 'Z')) && home[1] == ':' && (home[2] == '\\' || home[2] == '/')
		unc := strings.HasPrefix(home, `\\`) || strings.HasPrefix(home, "//")
		if unc {
			unc = len(strings.FieldsFunc(strings.TrimLeft(home, `\/`), func(r rune) bool { return r == '\\' || r == '/' })) >= 2
		}
		absolute = drive || unc
	}
	if !absolute {
		return "", errors.New("ZCode runtime locator must be an absolute target path")
	}
	if osName == "windows" {
		return strings.ReplaceAll(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")+"/bin/tenetora.exe", "/", `\`), nil
	}
	return strings.TrimRight(home, "/") + "/bin/tenetora", nil
}

// ExpectedDefinitions renders target argv, not shell strings. Windows output
// uses a real .exe; cross-target rendering is not native Windows execution.
func ExpectedDefinitions(home, osName string) ([]Definition, error) {
	command, err := targetExecutable(home, osName)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Description string `json:"description"`
		Hooks       map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type, Command string
				Args          []string
				TimeoutMS     int    `json:"timeoutMs"`
				StatusMessage string `json:"statusMessage"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	raw, err := templates.ReadFile("templates/hooks.json")
	if err != nil {
		return nil, err
	}
	if strictjson.Decode(raw, &doc) != nil || len(doc.Hooks) != 7 {
		return nil, errors.New("ZCode template event contract is invalid")
	}
	definitions := []Definition{}
	for _, event := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "SubagentStart", "SubagentStop", "Stop"} {
		for _, group := range doc.Hooks[event] {
			for _, entry := range group.Hooks {
				if entry.Type != "process" || len(entry.Args) != 6 || entry.Args[0] != "-I" || entry.Args[1] != "-B" || entry.Args[2] != "${ZCODE_PLUGIN_ROOT}/hooks/tenetora_hook.py" || entry.Args[4] != "--platform" || entry.Args[5] != "zcode" {
					return nil, errors.New("ZCode template is not the original process contract")
				}
				mode := entry.Args[3]
				onError := ""
				if event == "PreToolUse" {
					onError = "deny"
				}
				definitions = append(definitions, Definition{Event: event, Mode: mode, Matcher: group.Matcher, Command: command, Args: []string{"hook", mode, "--platform", "zcode", "--sdk-input"}, TimeoutMS: entry.TimeoutMS, StatusMessage: entry.StatusMessage, OnError: onError})
			}
		}
	}
	if len(definitions) != 8 {
		return nil, errors.New("ZCode template mode coverage is invalid")
	}
	return definitions, nil
}

func hooksDocument(definitions []Definition) ([]byte, error) {
	hooks := map[string][]any{}
	for _, d := range definitions {
		entry := map[string]any{"type": "process", "command": d.Command, "args": d.Args, "timeoutMs": d.TimeoutMS, "statusMessage": d.StatusMessage}
		if d.OnError != "" {
			entry["onError"] = d.OnError
		}
		group := map[string]any{"hooks": []any{entry}}
		if d.Matcher != "" {
			group["matcher"] = d.Matcher
		}
		hooks[d.Event] = append(hooks[d.Event], group)
	}
	return encode(map[string]any{"description": "Tenetora runtime governance hooks for ZCode", "hooks": hooks})
}
func packageFromIdentity(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	definitions, err := ExpectedDefinitions(home, osName)
	if err != nil {
		return Package{}, err
	}
	raw, err := templates.ReadFile("templates/plugin.json")
	if err != nil {
		return Package{}, err
	}
	var plugin map[string]any
	if strictjson.Decode(raw, &plugin) != nil {
		return Package{}, errors.New("ZCode plugin template is invalid")
	}
	plugin["version"] = version
	pluginRaw, err := encode(plugin)
	if err != nil {
		return Package{}, err
	}
	hooks, err := hooksDocument(definitions)
	if err != nil {
		return Package{}, err
	}
	definitionRaw, _ := json.Marshal(definitions)
	value := Package{Version: version, OS: osName, RuntimeHome: home, RuntimeManifestSHA256: manifestSHA, RuntimeSourceSHA256: sourceSHA, DefinitionSHA256: contentSHA(definitionRaw), PluginJSON: pluginRaw, HooksJSON: hooks, Definitions: definitions, Files: map[string][]byte{".zcode-plugin/plugin.json": pluginRaw, "hooks/hooks.json": hooks}}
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

// ExpectedPackage renders only a caller-supplied resource identity. It does not
// inspect a runtime, register a package or establish SDK loading/approval.
func ExpectedPackage(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	return packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
}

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
		return Package{}, errors.New("native runtime changed during ZCode materialization")
	}
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	return value, nil
}

// ValidateResources checks complete producer bytes only. It grants neither
// plugin registration/enablement nor ownership of a matching cache directory.
func ValidateResources(home, version, osName, manifestSHA, sourceSHA string, plugin, hooks []byte) error {
	expected, err := packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return err
	}
	for _, pair := range [][2][]byte{{plugin, expected.PluginJSON}, {hooks, expected.HooksJSON}} {
		var actual, want any
		if strictjson.Decode(pair[0], &actual) != nil || strictjson.Decode(pair[1], &want) != nil {
			return errors.New("ZCode materialized resource is invalid")
		}
		a, _ := json.Marshal(actual)
		w, _ := json.Marshal(want)
		if string(a) != string(w) {
			return errors.New("ZCode resource differs from the native runtime contract")
		}
	}
	return nil
}

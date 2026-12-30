// Package cursorintegration renders the existing three Cursor hooks from a
// verified native runtime. It never installs, trusts, or grants write ownership.
package cursorintegration

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

//go:embed templates/hooks.json
var templates embed.FS

type Definition struct {
	Event, Mode, Command string
	Timeout              int
	FailClosed           bool
	LoopLimit            *int
}

type Package struct {
	Version, OS, RuntimeHome, RuntimeManifestSHA256, RuntimeSourceSHA256, DefinitionSHA256 string
	HooksJSON                                                                              []byte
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

func targetCommand(home, osName string) (string, error) {
	if osName != "darwin" && osName != "linux" && osName != "windows" {
		return "", errors.New("unknown Cursor runtime platform")
	}
	if home == "" || strings.ContainsAny(home, "\x00\r\n") {
		return "", errors.New("Cursor runtime locator is not an unambiguous absolute path")
	}
	segments := strings.Split(strings.ReplaceAll(home, `\`, "/"), "/")
	for _, segment := range segments {
		if segment == ".." {
			return "", errors.New("Cursor runtime locator contains parent traversal")
		}
	}
	if osName == "windows" {
		drive := len(home) >= 3 && ((home[0] >= 'A' && home[0] <= 'Z') || (home[0] >= 'a' && home[0] <= 'z')) && home[1] == ':' && (home[2] == '\\' || home[2] == '/')
		unc := strings.HasPrefix(home, `\\`) || strings.HasPrefix(home, "//")
		if unc {
			parts := strings.FieldsFunc(strings.TrimLeft(home, `\/`), func(r rune) bool { return r == '\\' || r == '/' })
			unc = len(parts) >= 2
		}
		if !drive && !unc {
			return "", errors.New("Cursor runtime locator must be an absolute target path")
		}
		binary := strings.ReplaceAll(strings.TrimRight(home, `\/`)+`\bin\tenetora.exe`, "/", `\`)
		// Cursor Desktop runs Windows hooks through PowerShell. Its call
		// operator and literal single-quoted string avoid cmd interpolation.
		return "& '" + strings.ReplaceAll(binary, "'", "''") + "'", nil
	}
	if !strings.HasPrefix(home, "/") {
		return "", errors.New("Cursor runtime locator must be an absolute target path")
	}
	binary := path.Join(home, "bin", "tenetora")
	return "'" + strings.ReplaceAll(binary, "'", `'\''`) + "'", nil
}

// ExpectedDefinitions is target rendering only. A cross-OS output is not a
// native execution or an installation fact.
func ExpectedDefinitions(home, osName string) ([]Definition, error) {
	prefix, err := targetCommand(home, osName)
	if err != nil {
		return nil, err
	}
	var document struct {
		Version int `json:"version"`
		Hooks   map[string][]struct {
			Command    string `json:"command"`
			Timeout    int    `json:"timeout"`
			FailClosed bool   `json:"failClosed"`
			LoopLimit  *int   `json:"loop_limit"`
		} `json:"hooks"`
	}
	raw, err := templates.ReadFile("templates/hooks.json")
	if err != nil {
		return nil, err
	}
	if strictjson.Decode(raw, &document) != nil || document.Version != 1 || len(document.Hooks) != 3 {
		return nil, errors.New("Cursor template does not match the original event contract")
	}
	definitions := []Definition{}
	for _, pair := range [][2]string{{"sessionStart", "session-start"}, {"beforeShellExecution", "pre-tool-commit"}, {"stop", "stop"}} {
		entries := document.Hooks[pair[0]]
		if len(entries) != 1 || entries[0].Command != "__TENETORA_RUN_HOOK__ "+pair[1]+" --platform cursor" {
			return nil, errors.New("Cursor template command is not a known native hook")
		}
		e := entries[0]
		var limit *int
		if e.LoopLimit != nil {
			value := *e.LoopLimit
			limit = &value
		}
		definitions = append(definitions, Definition{Event: pair[0], Mode: pair[1], Command: prefix + " hook " + pair[1] + " --platform cursor", Timeout: e.Timeout, FailClosed: e.FailClosed, LoopLimit: limit})
	}
	return definitions, nil
}

func hooksDocument(definitions []Definition) ([]byte, error) {
	hooks := map[string][]any{}
	for _, d := range definitions {
		entry := map[string]any{"command": d.Command, "timeout": d.Timeout, "failClosed": d.FailClosed}
		if d.LoopLimit != nil {
			entry["loop_limit"] = *d.LoopLimit
		}
		hooks[d.Event] = []any{entry}
	}
	return encode(map[string]any{"version": 1, "hooks": hooks})
}

// ExpectedHooks renders the generated-only three-event document without
// selecting native-home state. Recovery qualification uses this pure contract
// before the existing installer has settled its own pending controller.
func ExpectedHooks(home, osName string) ([]byte, error) {
	definitions, err := ExpectedDefinitions(home, osName)
	if err != nil {
		return nil, err
	}
	return hooksDocument(definitions)
}

func packageFromIdentity(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	definitions, err := ExpectedDefinitions(home, osName)
	if err != nil {
		return Package{}, err
	}
	hooks, err := hooksDocument(definitions)
	if err != nil {
		return Package{}, err
	}
	definitionRaw, _ := json.Marshal(definitions)
	value := Package{Version: version, OS: osName, RuntimeHome: home, RuntimeManifestSHA256: manifestSHA, RuntimeSourceSHA256: sourceSHA, DefinitionSHA256: contentSHA(definitionRaw), HooksJSON: hooks, Definitions: definitions, Files: map[string][]byte{"hooks.json": hooks}}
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

// Materialize snapshots a verified native installation before and after
// rendering. Matching config bytes do not establish managed config ownership.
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
		return Package{}, errors.New("native runtime changed during Cursor resource materialization")
	}
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	return value, nil
}

// ValidateResources compares the generated document only. Shared user config
// should use AssessConfig, which retains unrelated hook entries as data.
func ValidateResources(home, version, osName, manifestSHA, sourceSHA string, hooks []byte) error {
	expected, err := packageFromIdentity(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return err
	}
	var actualValue, expectedValue any
	if strictjson.Decode(hooks, &actualValue) != nil || strictjson.Decode(expected.HooksJSON, &expectedValue) != nil {
		return errors.New("Cursor materialized resource is invalid")
	}
	actual, _ := json.Marshal(actualValue)
	want, _ := json.Marshal(expectedValue)
	if string(actual) != string(want) {
		return errors.New("Cursor materialized resource differs from the native runtime contract")
	}
	return nil
}

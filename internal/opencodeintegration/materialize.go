// Package opencodeintegration renders the existing OpenCode plugin against a verified
// native Go runtime. Rendering does not install or activate the extension.
package opencodeintegration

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
)

//go:embed templates/plugin.js
var templates embed.FS

const Marker = "tenetora-go-opencode-runtime-adapter-v1"

type Package struct {
	Version, OS, RuntimeHome, RuntimeManifestSHA256, RuntimeSourceSHA256, DefinitionSHA256 string
	PluginJS                                                                               []byte
	Files                                                                                  map[string][]byte
}

func contentSHA(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func nativeCommand(home, osName string) (string, error) {
	if osName != "darwin" && osName != "linux" && osName != "windows" {
		return "", errors.New("unsupported OpenCode runtime platform")
	}
	absolute := strings.HasPrefix(home, "/")
	if osName == "windows" {
		absolute = len(home) >= 3 && ((home[0] >= 'A' && home[0] <= 'Z') || (home[0] >= 'a' && home[0] <= 'z')) && home[1] == ':' && (home[2] == '\\' || home[2] == '/') || strings.HasPrefix(home, `\\`)
	}
	if !absolute || strings.ContainsAny(home, "\x00\r\n") {
		return "", errors.New("OpenCode runtime locator must be an unambiguous absolute path")
	}
	if osName == "windows" {
		return strings.ReplaceAll(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")+"/bin/tenetora.exe", "/", `\`), nil
	}
	return strings.TrimRight(home, "/") + "/bin/tenetora", nil
}

// ExpectedResource is a pure target renderer. It grants no installation,
// trust, write or deletion authority; its supplied identity is not attestation.
func ExpectedResource(home, version, osName, manifestSHA, sourceSHA string) ([]byte, error) {
	command, err := nativeCommand(home, osName)
	if err != nil {
		return nil, err
	}
	raw, err := templates.ReadFile("templates/plugin.js")
	if err != nil {
		return nil, err
	}
	quote := func(value string) string { raw, _ := json.Marshal(value); return string(raw) }
	return []byte(strings.NewReplacer(
		"__TENETORA_VERSION_JSON__", quote(version),
		"__TENETORA_HOME_JSON__", quote(home),
		"__TENETORA_COMMAND_JSON__", quote(command),
		"__TENETORA_MANIFEST_JSON__", quote(manifestSHA),
		"__TENETORA_SOURCE_JSON__", quote(sourceSHA),
	).Replace(string(raw))), nil
}

func packageFromIdentity(home, version, osName, manifestSHA, sourceSHA string) (Package, error) {
	raw, err := ExpectedResource(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return Package{}, err
	}
	value := Package{Version: version, OS: osName, RuntimeHome: home, RuntimeManifestSHA256: manifestSHA, RuntimeSourceSHA256: sourceSHA, DefinitionSHA256: contentSHA(raw), PluginJS: raw, Files: map[string][]byte{"plugins/tenetora.js": raw}}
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
		return Package{}, errors.New("native runtime changed during OpenCode materialization")
	}
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	return value, nil
}

// ValidateResource binds exact extension bytes to the supplied native identity.
// A matching file is not proof that Tenetora owns that file or its directory.
func ValidateResource(home, version, osName, manifestSHA, sourceSHA string, extension []byte) error {
	expected, err := ExpectedResource(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return err
	}
	if string(expected) != string(extension) {
		return errors.New("OpenCode extension differs from the native runtime contract")
	}
	return nil
}

// Package dshintegration renders the existing Cordis bundle against a verified
// Go runtime. DSH has no Tenetora Hook events; its bundle calls native CLI APIs.
package dshintegration

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

//go:embed templates
var templates embed.FS

const PackageName = "@lcgyl/tenetora-dsh"
const Format = "tenetora-go-dsh-bundle-v1"
const Marker = "tenetora-go-dsh-runtime-adapter-v1"

type Package struct {
	Version, OS, RuntimeHome, RuntimeManifestSHA256, RuntimeSourceSHA256, DefinitionSHA256 string
	Files                                                                                  map[string][]byte
}

func contentSHA(raw []byte) string { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }
func nativeCommand(home, osName string) (string, error) {
	if osName != "darwin" && osName != "linux" && osName != "windows" {
		return "", errors.New("unsupported DSH runtime platform")
	}
	abs := strings.HasPrefix(home, "/")
	if osName == "windows" {
		abs = len(home) >= 3 && ((home[0] >= 'A' && home[0] <= 'Z') || (home[0] >= 'a' && home[0] <= 'z')) && home[1] == ':' && (home[2] == '\\' || home[2] == '/') || strings.HasPrefix(home, `\\`)
	}
	if !abs || strings.ContainsAny(home, "\x00\r\n") {
		return "", errors.New("DSH runtime locator must be an unambiguous absolute path")
	}
	if osName == "windows" {
		return strings.ReplaceAll(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")+"/bin/tenetora.exe", "/", `\`), nil
	}
	return strings.TrimRight(home, "/") + "/bin/tenetora", nil
}

func ExpectedFiles(home, version, osName, manifestSHA, sourceSHA string) (map[string][]byte, error) {
	command, err := nativeCommand(home, osName)
	if err != nil {
		return nil, err
	}
	quote := func(value string) string { raw, _ := json.Marshal(value); return string(raw) }
	files := map[string][]byte{}
	err = fs.WalkDir(templates, "templates", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		raw, err := templates.ReadFile(name)
		if err != nil {
			return err
		}
		relative := strings.TrimPrefix(name, "templates/")
		raw = []byte(strings.NewReplacer("__TENETORA_EXECUTABLE_JSON__", quote(command), "__TENETORA_VERSION_JSON__", quote(version), "__TENETORA_ROOT_JSON__", quote(home), "__TENETORA_MANIFEST_JSON__", quote(manifestSHA), "__TENETORA_SOURCE_JSON__", quote(sourceSHA)).Replace(string(raw)))
		files[relative] = raw
		return nil
	})
	if err != nil {
		return nil, err
	}
	var metadata map[string]any
	if strictjson.Decode(files["package.json"], &metadata) != nil {
		return nil, errors.New("DSH bundle template is invalid")
	}
	metadata["version"] = version
	metadata["tenetora"] = map[string]any{"format": Format, "runtime_home": home, "os": osName, "manifest_sha256": manifestSHA, "source_sha256": sourceSHA}
	files["package.json"], err = json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return nil, err
	}
	files["package.json"] = append(files["package.json"], '\n')
	for _, name := range tenetora.LifecycleSkills() {
		body, err := tenetora.LifecycleInstruction(name)
		if err != nil {
			return nil, err
		}
		files[path.Join("skills", name, "SKILL.md")] = body
		files[path.Join("skills", name, "VERSION")] = []byte(version + "\n")
	}
	return files, nil
}

// Materialize snapshots only an already verified native runtime. A rendered
// bundle neither selects a profile nor authenticates managed file ownership.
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
	files, err := ExpectedFiles(home, bundle.Manifest.Version, bundle.Manifest.OS, receipt.ManifestSHA256, bundle.Manifest.SourceSHA256)
	if err != nil {
		return Package{}, err
	}
	hashes := map[string]string{}
	for name, raw := range files {
		hashes[name] = contentSHA(raw)
	}
	raw, _ := json.Marshal(hashes)
	value := Package{Version: bundle.Manifest.Version, OS: bundle.Manifest.OS, RuntimeHome: home, RuntimeManifestSHA256: receipt.ManifestSHA256, RuntimeSourceSHA256: bundle.Manifest.SourceSHA256, DefinitionSHA256: contentSHA(raw), Files: files}
	current, currentReceipt, err := nativeinstall.Inspect(home)
	if err != nil || currentReceipt != receipt || current.ManifestSHA256 != bundle.ManifestSHA256 {
		return Package{}, errors.New("native runtime changed during DSH materialization")
	}
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	return value, nil
}

// ValidateResources is exact executable-resource comparison, not ownership or
// profile selection. The caller owns filesystem enumeration and snapshotting.
func ValidateResources(home, version, osName, manifestSHA, sourceSHA string, files map[string][]byte) error {
	expected, err := ExpectedFiles(home, version, osName, manifestSHA, sourceSHA)
	if err != nil {
		return err
	}
	if len(files) != len(expected) {
		return errors.New("DSH bundle resource set is incomplete or ambiguous")
	}
	for name, want := range expected {
		got, present := files[name]
		if !present || string(got) != string(want) {
			return errors.New("DSH bundle differs from the native runtime contract")
		}
	}
	return nil
}

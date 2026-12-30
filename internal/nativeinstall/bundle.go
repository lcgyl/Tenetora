// Package nativeinstall owns the native runtime bundle and installation layout.
// Host integration is a separate installation surface; runtime-only setup never
// claims that plugins, skills, hooks or project governance have been installed.
package nativeinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const BundleFormat = "tenetora-native-runtime-v1"
const ReceiptFormat = "tenetora-native-install-v1"
const ReceiptFormatV2 = "tenetora-native-install-v2"
const ReceiptPath = "runtime-installation.json"

var digestPattern = lazypattern.New(`^[0-9a-f]{64}$`)
var versionPattern = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`)

func validReleaseID(id, sha string) bool {
	return digestPattern.MatchString(sha) && len(id) > 65 && len(id) <= 220 &&
		strings.HasSuffix(id, "-"+sha) && versionPattern.MatchString(id[:len(id)-65])
}

type File struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   int    `json:"mode"`
}
type Manifest struct {
	Format                 string                     `json:"format"`
	Version                string                     `json:"version"`
	OS                     string                     `json:"os"`
	Arch                   string                     `json:"arch"`
	SourceSHA256           string                     `json:"source_sha256"`
	PlatformResourceSHA256 string                     `json:"platform_resource_sha256"`
	Files                  map[string]json.RawMessage `json:"files"`
}
type Bundle struct {
	Manifest       Manifest
	ManifestSHA256 string
	ManifestBytes  []byte
	Binary         []byte
	BinaryFile     File
}

func binaryPath(osName string) string {
	if osName == "windows" {
		return "bin/tenetora.exe"
	}
	return "bin/tenetora"
}
func digest(content []byte) string {
	value := sha256.Sum256(content)
	return hex.EncodeToString(value[:])
}

// Verify reads and seals bundle bytes before any target-home write or execution.
// The expected manifest digest is an explicit source identity supplied by the
// caller, not a digest copied out of the same untrusted manifest.
func Verify(source, expected string) (Bundle, error) {
	return VerifyTarget(source, expected, runtime.GOOS, runtime.GOARCH)
}

// VerifyTarget shares the installation bundle contract with the release
// tooling. The caller explicitly selects the packaging target.
func VerifyTarget(source, expected, osName, arch string) (Bundle, error) {
	if !digestPattern.MatchString(expected) {
		return Bundle{}, errors.New("an explicit manifest SHA256 is required")
	}
	absolute, err := filepath.Abs(source)
	if err != nil {
		return Bundle{}, err
	}
	selected, err := installregistry.NormalizePath(absolute, "")
	if err != nil {
		return Bundle{}, err
	}
	store, err := safeio.OpenInput(selected)
	if err != nil {
		return Bundle{}, err
	}
	defer store.Close()
	current, err := installregistry.NormalizePath(absolute, "")
	if err != nil || current != selected || store.Path() != selected {
		return Bundle{}, errors.Join(safeio.ErrChanged, err)
	}
	raw, err := store.ReadFile("manifest.json", strictjson.MaxBytes)
	if err != nil {
		return Bundle{}, err
	}
	manifest, _, err := verifyManifestTarget(raw, expected, osName, arch)
	if err != nil {
		return Bundle{}, err
	}
	name := binaryPath(manifest.OS)
	binary, err := store.ReadFile(name, 64*1024*1024)
	if err != nil {
		return Bundle{}, err
	}
	bundle, err := verifyOwnedBundle(raw, binary, expected, osName, arch)
	if err != nil {
		return Bundle{}, err
	}
	// Inventory is read from the same selected source root as its bytes. Do
	// not reopen the source pathname (which also conflicts with a retained
	// Windows creator DELETE handle). Every descendant is still unredirected.
	entries, err := store.ReadRootDirBounded(context.Background(), 2)
	if err != nil {
		return Bundle{}, err
	}
	if len(entries) != 2 {
		return Bundle{}, errors.New("unexpected native bundle inventory")
	}
	for _, entry := range entries {
		if entry.Name() == "bin" && entry.IsDir() && entry.Type() == fs.ModeDir {
			continue
		}
		if entry.Name() == "manifest.json" && entry.Type().IsRegular() {
			continue
		}
		return Bundle{}, errors.New("native bundle contains an unexpected, redirected or special entry")
	}
	children, err := store.ReadDirBounded(context.Background(), "bin", 1)
	if err != nil {
		return Bundle{}, err
	}
	if len(children) != 1 || children[0].Name() != strings.TrimPrefix(name, "bin/") || !children[0].Type().IsRegular() {
		return Bundle{}, errors.New("unexpected native bundle bin inventory")
	}
	return bundle, nil
}

// VerifySealed validates only explicitly supplied bytes, with no path I/O or
// execution. expected must come from the caller's already bound source record,
// never from an untrusted manifest being checked. Bounded inputs are copied
// before parsing so later caller mutations cannot alter this Bundle's bytes.
// Concurrent input mutation during the call is still a caller data race.
//
// This shares Verify's strict identity, file metadata, digest, current-platform
// and executable-header contract. It does not attest directory inventories,
// roots, permissions, launcher ownership or source-record provenance: the
// pinned caller must check those independently, including its metadata fence.
func VerifySealed(manifestBytes, binaryBytes []byte, expected string) (Bundle, error) {
	return VerifySealedTarget(manifestBytes, binaryBytes, expected, runtime.GOOS, runtime.GOARCH)
}

// VerifySealedTarget applies the same native byte validation for packaging.
// It never permits execution of a cross-target binary.
func VerifySealedTarget(manifestBytes, binaryBytes []byte, expected, osName, arch string) (Bundle, error) {
	if len(manifestBytes) > strictjson.MaxBytes || len(binaryBytes) > 64*1024*1024 {
		return Bundle{}, errors.New("native sealed input exceeds its bounded size limit")
	}
	if !digestPattern.MatchString(expected) {
		return Bundle{}, errors.New("an explicit manifest SHA256 is required")
	}
	raw, binary := bytes.Clone(manifestBytes), bytes.Clone(binaryBytes)
	return verifyOwnedBundle(raw, binary, expected, osName, arch)
}

// verifyOwnedBundle takes ownership of bytes read into private buffers.
func verifyOwnedBundle(raw, binary []byte, expected, osName, arch string) (Bundle, error) {
	manifest, file, err := verifySealedMetadata(raw, binary, expected, osName, arch)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{Manifest: manifest, ManifestSHA256: expected, ManifestBytes: raw, Binary: binary, BinaryFile: file}, nil
}

// VerifySealedMetadata authenticates already selected bytes for read-only
// inspection. It retains neither input and does not construct an executable
// bundle. The caller must still fence its selected filesystem objects.
func VerifySealedMetadata(manifestBytes, binaryBytes []byte, expected string) (Manifest, File, error) {
	return verifySealedMetadata(manifestBytes, binaryBytes, expected, runtime.GOOS, runtime.GOARCH)
}

func verifySealedMetadata(raw, binary []byte, expected, osName, arch string) (Manifest, File, error) {
	if len(raw) > strictjson.MaxBytes || len(binary) > 64*1024*1024 {
		return Manifest{}, File{}, errors.New("native sealed input exceeds its bounded size limit")
	}
	manifest, file, err := verifyManifestTarget(raw, expected, osName, arch)
	if err != nil {
		return Manifest{}, File{}, err
	}
	if int64(len(binary)) != file.Size || digest(binary) != file.SHA256 {
		return Manifest{}, File{}, errors.New("native binary bytes differ from the manifest")
	}
	if err := verifyExecutable(binary, manifest.OS, manifest.Arch); err != nil {
		return Manifest{}, File{}, err
	}
	return manifest, file, nil
}

func verifyManifest(raw []byte, expected string) (Manifest, File, error) {
	return verifyManifestTarget(raw, expected, runtime.GOOS, runtime.GOARCH)
}

func verifyManifestTarget(raw []byte, expected, osName, arch string) (Manifest, File, error) {
	invalid := func(err error) (Manifest, File, error) { return Manifest{}, File{}, err }
	if (osName != "darwin" && osName != "linux" && osName != "windows") || (arch != "amd64" && arch != "arm64") {
		return invalid(errors.New("unsupported native bundle target"))
	}
	if !digestPattern.MatchString(expected) {
		return invalid(errors.New("an explicit manifest SHA256 is required"))
	}
	if len(raw) > strictjson.MaxBytes {
		return invalid(errors.New("native manifest exceeds its bounded size limit"))
	}
	if digest(raw) != expected {
		return invalid(errors.New("native bundle manifest SHA256 mismatch"))
	}
	var manifest Manifest
	if err := strictjson.DecodeFields(raw, &manifest, "format", "version", "os", "arch", "source_sha256", "platform_resource_sha256", "files"); err != nil {
		return invalid(err)
	}
	if manifest.Format != BundleFormat || !versionPattern.MatchString(manifest.Version) || !digestPattern.MatchString(manifest.SourceSHA256) || !digestPattern.MatchString(manifest.PlatformResourceSHA256) {
		return invalid(errors.New("native bundle identity is invalid"))
	}
	if !validReleaseID(manifest.Version+"-"+expected, expected) {
		return invalid(errors.New("native release identity exceeds its valid locator bounds"))
	}
	if manifest.OS != osName || manifest.Arch != arch {
		return invalid(errors.New("native bundle targets another OS or architecture"))
	}
	name := binaryPath(manifest.OS)
	if len(manifest.Files) != 1 || manifest.Files[name] == nil {
		return invalid(errors.New("native runtime file inventory is invalid"))
	}
	var file File
	if err := strictjson.DecodeFields(manifest.Files[name], &file, "sha256", "size", "mode"); err != nil {
		return invalid(err)
	}
	if !digestPattern.MatchString(file.SHA256) || file.Size <= 0 || file.Size > 64*1024*1024 || file.Mode != 0o700 {
		return invalid(errors.New("native binary metadata is invalid"))
	}
	return manifest, file, nil
}

func verifyExecutable(content []byte, osName, arch string) error {
	reader := bytes.NewReader(content)
	switch osName {
	case "darwin":
		file, err := macho.NewFile(reader)
		if err != nil {
			return errors.New("native binary is not a Mach-O executable")
		}
		defer file.Close()
		expected := macho.CpuAmd64
		if arch == "arm64" {
			expected = macho.CpuArm64
		}
		if file.Type != macho.TypeExec || file.Cpu != expected {
			return errors.New("native Mach-O architecture or type mismatch")
		}
	case "linux":
		file, err := elf.NewFile(reader)
		if err != nil {
			return errors.New("native binary is not an ELF executable")
		}
		defer file.Close()
		expected := elf.EM_X86_64
		if arch == "arm64" {
			expected = elf.EM_AARCH64
		}
		if file.Class != elf.ELFCLASS64 || file.Machine != expected || file.Type != elf.ET_EXEC && file.Type != elf.ET_DYN {
			return errors.New("native ELF architecture or type mismatch")
		}
	case "windows":
		file, err := pe.NewFile(reader)
		if err != nil {
			return errors.New("native binary is not a PE executable")
		}
		defer file.Close()
		expected := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
		if arch == "arm64" {
			expected = pe.IMAGE_FILE_MACHINE_ARM64
		}
		if file.Machine != expected || file.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
			return errors.New("native PE architecture or type mismatch")
		}
	default:
		return errors.New("unsupported native runtime platform")
	}
	return nil
}

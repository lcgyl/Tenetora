package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	debugbuild "debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/releasefetch"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func runReleaseContract(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Select version, compare, bundle, archive, or fetch.")
		return 2
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var result any
	var err error
	switch args[0] {
	case "defaults-version":
		if len(args) != 1 {
			return 2
		}
		revision, _, packErr := tenetora.ProjectDefaultPack()
		result, err = releaseDefaultsRevision{Revision: revision}, packErr
	case "version":
		if len(args) != 2 {
			return 2
		}
		version, parseErr := releasefetch.ParseNativeVersion(args[1])
		result, err = map[string]string{"version": version.String(), "channel": version.Channel()}, parseErr
	case "compare":
		if len(args) != 3 {
			return 2
		}
		order, compareErr := releasefetch.CompareNativeVersions(args[1], args[2])
		result, err = map[string]int{"order": order}, compareErr
	case "bundle":
		flags := flag.NewFlagSet("__release-contract bundle", flag.ContinueOnError)
		flags.SetOutput(stderr)
		source := flags.String("source-dir", "", "Precompiled bundle")
		pin := flags.String("sha256", "", "Expected manifest SHA256")
		osName := flags.String("os", "", "Expected operating system")
		arch := flags.String("arch", "", "Expected architecture")
		expectedVersion := flags.String("version", "", "Expected version")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *source == "" || *expectedVersion == "" {
			return 2
		}
		result, err = verifyReleaseContractBundle(*source, *pin, *osName, *arch, *expectedVersion)
	case "archive":
		flags := flag.NewFlagSet("__release-contract archive", flag.ContinueOnError)
		flags.SetOutput(stderr)
		filename := flags.String("zip-file", "", "Native ZIP")
		pin := flags.String("sha256", "", "Expected ZIP SHA256")
		descriptor := flags.String("release-descriptor-file", "", "Verified release descriptor")
		channel := flags.String("channel", "", "Expected channel")
		osName := flags.String("os", "", "Expected operating system")
		arch := flags.String("arch", "", "Expected architecture")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *filename == "" || *descriptor == "" {
			return 2
		}
		result, err = verifyReleaseContractArchive(ctx, *filename, *pin, *descriptor, *channel, *osName, *arch)
	case "fetch":
		flags := flag.NewFlagSet("__release-contract fetch", flag.ContinueOnError)
		flags.SetOutput(stderr)
		base := flags.String("release-index-base", "", "Explicit native channel source")
		channel := flags.String("channel", "", "Expected channel")
		version := flags.String("version", "", "Expected release")
		osName := flags.String("os", runtime.GOOS, "Expected operating system")
		arch := flags.String("arch", runtime.GOARCH, "Expected architecture")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *base == "" || *channel == "" || *version == "" {
			return 2
		}
		result, err = fetchReleaseContract(ctx, *base, *channel, *version, *osName, *arch)
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return 1
	}
	return 0
}

func fetchReleaseContract(ctx context.Context, base, channel, version, osName, arch string) (map[string]any, error) {
	requested, err := releasefetch.ParseNativeVersion(version)
	if err != nil || requested.Channel() != channel {
		return nil, errors.Join(errors.New("expected version and channel disagree"), err)
	}
	selected, err := releasefetch.ResolveReleaseTarget(ctx, releasefetch.SourceOptions{
		IndexBase: base, Channel: channel,
	}, osName, arch, releasefetch.DownloadMetadata)
	if err != nil {
		return nil, err
	}
	desc := selected.Descriptor()
	if desc.Version != version {
		return nil, errors.New("channel points to another native release")
	}
	raw, err := releasefetch.DownloadZIP(ctx, selected.ZIPURL())
	if err != nil {
		return nil, err
	}
	bundle, err := selected.VerifyArchive(ctx, raw)
	if err != nil {
		return nil, err
	}
	result, err := releaseContractBundleFacts(bundle, osName, arch, version)
	if err == nil {
		result["channel"], result["zip_sha256"], result["zip_size"] = desc.Channel, desc.ZIPHash, desc.ZIPSize
		result["descriptor_sha256"] = selected.DescriptorSHA256()
	}
	return result, err
}

func verifyReleaseContractBundle(source, pin, osName, arch, version string) (map[string]any, error) {
	bundle, err := nativeinstall.VerifyTarget(source, pin, osName, arch)
	if err != nil {
		return nil, err
	}
	return releaseContractBundleFacts(bundle, osName, arch, version)
}

func releaseContractBundleFacts(bundle nativeinstall.Bundle, osName, arch, version string) (map[string]any, error) {
	if bundle.Manifest.Version != version {
		return nil, errors.New("native bundle version differs from the requested version")
	}
	resources, _, err := tenetora.PlatformResource()
	if err != nil || resources != bundle.Manifest.PlatformResourceSHA256 {
		return nil, errors.Join(errors.New("native bundle resources differ from the packaging contract"), err)
	}
	info, err := debugbuild.Read(bytes.NewReader(bundle.Binary))
	if err != nil || info.Path != "github.com/lcgyl/tenetora/cmd/tenetora" || info.Main.Path != "github.com/lcgyl/tenetora" {
		return nil, errors.Join(errors.New("native executable build metadata is invalid"), err)
	}
	settings := map[string]string{}
	for _, item := range info.Settings {
		settings[item.Key] = item.Value
	}
	if settings["GOOS"] != osName || settings["GOARCH"] != arch || settings["-buildmode"] != "exe" || settings["-trimpath"] != "true" {
		return nil, errors.New("native executable build settings differ from the packaging contract")
	}
	if info.Main.Replace != nil || settings["CGO_ENABLED"] != "0" {
		return nil, errors.New("native executable uses a replaced module or a nonportable build")
	}
	for _, dependency := range info.Deps {
		if dependency.Replace != nil || dependency.Path == "" || filepath.IsAbs(dependency.Path) ||
			dependency.Version == "" || dependency.Sum == "" {
			return nil, errors.New("native executable contains an unverified dependency source")
		}
	}
	stamp, err := buildinfo.ReadBinaryIdentity(bundle.Binary)
	if err != nil || stamp.Version != version || stamp.SourceSHA256 != bundle.Manifest.SourceSHA256 ||
		stamp.ResourceSHA256 != bundle.Manifest.PlatformResourceSHA256 {
		return nil, errors.Join(errors.New("native executable identity differs from the release manifest"), err)
	}
	if version != "0.0.0-go-dev" && stamp.Commit == "unknown" {
		return nil, errors.New("release executable source commit is missing")
	}
	return map[string]any{
		"version": bundle.Manifest.Version, "os": bundle.Manifest.OS, "arch": bundle.Manifest.Arch,
		"commit":        stamp.Commit,
		"source_sha256": bundle.Manifest.SourceSHA256, "manifest_sha256": bundle.ManifestSHA256,
		"binary_sha256": bundle.BinaryFile.SHA256, "binary_size": bundle.BinaryFile.Size, "go_version": info.GoVersion,
		"release_index_base": stamp.ReleaseIndexBase,
	}, nil
}

func readContractFile(ctx context.Context, filename string, limit int64) (raw []byte, returned error) {
	store, err := safeio.OpenInput(filepath.Dir(filename))
	if err != nil {
		return nil, err
	}
	defer func() { returned = errors.Join(returned, store.Close()) }()
	raw, selected, err := store.SelectInput(ctx, filepath.Base(filename), limit, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	return raw, errors.Join(selected.Check(ctx, store, filepath.Base(filename)), selected.Close())
}

func verifyReleaseContractArchive(ctx context.Context, filename, pin, descriptorPath, channel, osName, arch string) (map[string]any, error) {
	descriptor, err := readContractFile(ctx, descriptorPath, releasefetch.MaxReleaseMetadataBytes)
	if err != nil {
		return nil, err
	}
	identity, err := releasefetch.ParseReleaseDescriptorTarget(descriptor, channel, osName, arch)
	if err != nil {
		return nil, err
	}
	if pin != identity.ZIPHash || filepath.Base(filename) != identity.ZIPKey {
		return nil, errors.New("explicit ZIP identity disagrees with the release descriptor")
	}
	raw, err := readContractFile(ctx, filename, releasefetch.MaxArchiveBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != pin || int64(len(raw)) != identity.ZIPSize {
		return nil, errors.New("native ZIP digest or size mismatch")
	}
	bundle, err := releasefetch.VerifyZIPTarget(ctx, raw, identity.ManifestSHA256, osName, arch)
	if err != nil {
		return nil, err
	}
	result, err := releaseContractBundleFacts(bundle, osName, arch, identity.Version)
	if err != nil {
		return nil, err
	}
	result["channel"], result["zip_sha256"], result["zip_size"] = identity.Channel, identity.ZIPHash, identity.ZIPSize
	return result, nil
}

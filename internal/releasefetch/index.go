package releasefetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const MaxReleaseMetadataBytes int64 = 4096
const ChannelFormat = "tenetora-native-channel-v1"
const DescriptorFormat = "tenetora-native-release-v1"

type SourceError struct {
	Code  string
	Cause error
}

func (e *SourceError) Error() string             { return "native release source failed: " + e.Code }
func (e *SourceError) Unwrap() error             { return e.Cause }
func sourceError(code string, cause error) error { return &SourceError{code, cause} }

type SourceOptions struct {
	IndexBase, MirrorURL, ManifestURL, ZIPURL                      string
	Channel, CurrentChannel, CurrentVersion, CurrentManifestSHA256 string
	DefaultIndexBase                                               string
	Environment                                                    map[string]string
	reservedVersion, reservedManifest                              string
}
type ChannelRecord struct {
	Format  string `json:"format"`
	Channel string `json:"channel"`
	Version string `json:"version"`
}
type ReleaseDescriptor struct {
	Format         string `json:"format"`
	Channel        string `json:"channel"`
	Version        string `json:"version"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ZIPHash        string `json:"zip_sha256"`
	ZIPSize        int64  `json:"zip_size"`
	ZIPKey         string `json:"zip_key"`
}
type SelectionFacts struct {
	SourceKind        string `json:"source_kind"`
	RequestedChannel  string `json:"requested_channel"`
	EffectiveChannel  string `json:"effective_channel"`
	ChannelExplicit   bool   `json:"channel_explicit"`
	PreviewFallback   bool   `json:"preview_fallback"`
	Version           string `json:"version"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	VersionComparison string `json:"version_comparison"`
	AlreadyCurrent    bool   `json:"already_current"`
	RemoteResolution  bool   `json:"remote_resolution"`
}

// ResolvedRelease retains the exact bounded descriptor used by selection.
// A caller cannot mutate its internal record or replace the independent pin.
// Returned facts describe acquisition, never a committed current/channel/store.
type ResolvedRelease struct {
	raw        []byte
	descriptor ReleaseDescriptor
	facts      SelectionFacts
	zipURL     string
}

func (r ResolvedRelease) Descriptor() ReleaseDescriptor { return r.descriptor }
func (r ResolvedRelease) Facts() SelectionFacts         { return r.facts }
func (r ResolvedRelease) ZIPURL() string                { return r.zipURL }
func (r ResolvedRelease) DescriptorSHA256() string {
	sum := sha256.Sum256(r.raw)
	return hex.EncodeToString(sum[:])
}

// VerifyArchive verifies the downloaded ZIP for the selected platform.
func (r ResolvedRelease) VerifyArchive(ctx context.Context, raw []byte) (nativeinstall.Bundle, error) {
	d := r.descriptor
	if err := checkArchiveTransport(ctx, d, raw); err != nil {
		return nativeinstall.Bundle{}, err
	}
	bundle, err := VerifyZIPTarget(ctx, raw, d.ManifestSHA256, d.OS, d.Arch)
	if err == nil && bundle.Manifest.Version != d.Version {
		return nativeinstall.Bundle{}, sourceError("descriptor-inner-version-mismatch", nil)
	}
	return bundle, err
}
func (r ResolvedRelease) OpenZIP(ctx context.Context, raw []byte) (*LocalArchive, error) {
	a, _, err := VerifyReleaseBytes(ctx, r.raw, raw, r.descriptor.Channel)
	return a, err
}

func validDigest(text string) bool {
	return len(text) == 64 && strings.Trim(text, "0123456789abcdef") == ""
}
func validChannel(text string) bool { return text == "stable" || text == "preview" }
func configuredSourceValue(env map[string]string, key string) string {
	return strings.TrimSpace(env[key])
}

// SourceEnvironment is a fresh, caller-owned snapshot. Explicit source flags
// select one whole family and do not borrow a sibling URL from the environment.
func SourceEnvironmentConfigured(env map[string]string) bool {
	for _, key := range []string{"TENETORA_RELEASE_INDEX_BASE", "TENETORA_RELEASE_MIRROR", "TENETORA_RELEASE_MANIFEST_URL", "TENETORA_RELEASE_ZIP_URL"} {
		if configuredSourceValue(env, key) != "" {
			return true
		}
	}
	return false
}
func configureSource(o SourceOptions) (kind, base, manifest, archive, channel string, explicit bool, err error) {
	env := o.Environment
	index, mirror, m, z := o.IndexBase, o.MirrorURL, o.ManifestURL, o.ZIPURL
	if index == "" && mirror == "" && m == "" && z == "" {
		index = configuredSourceValue(env, "TENETORA_RELEASE_INDEX_BASE")
		mirror = configuredSourceValue(env, "TENETORA_RELEASE_MIRROR")
		m = configuredSourceValue(env, "TENETORA_RELEASE_MANIFEST_URL")
		z = configuredSourceValue(env, "TENETORA_RELEASE_ZIP_URL")
	}
	if index == "" && mirror == "" && m == "" && z == "" {
		index = o.DefaultIndexBase
	}
	groups := 0
	if index != "" {
		groups++
	}
	if mirror != "" {
		groups++
	}
	if m != "" || z != "" {
		groups++
	}
	if groups != 1 {
		return "", "", "", "", "", false, sourceError("source-conflict-or-missing", nil)
	}
	if m != "" || z != "" {
		if m == "" || z == "" {
			return "", "", "", "", "", false, sourceError("paired-urls-required", nil)
		}
		kind = "direct-pair"
		manifest = m
		archive = z
	} else if index != "" {
		kind = "index"
		base = index
	} else {
		kind = "mirror"
		base = mirror
	}
	for _, value := range []string{base, manifest, archive} {
		if value != "" {
			if _, e := downloadURL(value); e != nil {
				return "", "", "", "", "", false, sourceError("source-url-invalid", e)
			}
		}
	}
	channel = o.Channel
	if channel == "" {
		channel = configuredSourceValue(env, "TENETORA_CHANNEL")
	}
	explicit = channel != ""
	if channel == "" {
		channel = o.CurrentChannel
	}
	if channel == "" {
		channel = "stable"
	}
	if !validChannel(channel) || o.CurrentChannel != "" && !validChannel(o.CurrentChannel) {
		return "", "", "", "", "", false, sourceError("channel-invalid", nil)
	}
	return
}
func objectURL(base, key string) (string, error) {
	u, err := downloadURL(base)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(u.EscapedPath(), "/") {
		u.Path += "/"
		if u.RawPath != "" {
			u.RawPath += "/"
		}
	}
	v, err := url.Parse(key)
	if err != nil || v.IsAbs() || v.Host != "" || strings.ContainsAny(key, "\\?#") || strings.HasPrefix(key, "/") {
		return "", sourceError("object-key-invalid", nil)
	}
	return u.ResolveReference(v).String(), nil
}
func descriptorURL(base, channel, version, osName, arch string) (string, error) {
	return objectURL(base, channel+"/"+version+"/"+osName+"-"+arch+".json")
}
func parseChannel(raw []byte, want string) (ChannelRecord, error) {
	var record ChannelRecord
	if int64(len(raw)) > MaxReleaseMetadataBytes {
		return record, sourceError("channel-metadata-too-large", nil)
	}
	if err := strictjson.DecodeFields(raw, &record, "format", "channel", "version"); err != nil {
		return record, sourceError("channel-metadata-invalid", err)
	}
	v, err := ParseNativeVersion(record.Version)
	if err != nil || record.Format != ChannelFormat || record.Channel != want || v.Channel() != want {
		return record, sourceError("channel-identity-mismatch", err)
	}
	return record, nil
}
func ParseReleaseDescriptor(raw []byte, wantChannel string) (ReleaseDescriptor, error) {
	return ParseReleaseDescriptorTarget(raw, wantChannel, runtime.GOOS, runtime.GOARCH)
}

func ParseReleaseDescriptorTarget(raw []byte, wantChannel, osName, arch string) (ReleaseDescriptor, error) {
	var d ReleaseDescriptor
	if int64(len(raw)) > MaxReleaseMetadataBytes {
		return d, sourceError("descriptor-too-large", nil)
	}
	if err := strictjson.DecodeFields(raw, &d, "format", "channel", "version", "os", "arch", "manifest_sha256", "zip_sha256", "zip_size", "zip_key"); err != nil {
		return d, sourceError("descriptor-invalid", err)
	}
	v, err := ParseNativeVersion(d.Version)
	if err != nil || d.Format != DescriptorFormat || !validChannel(wantChannel) || d.Channel != wantChannel || v.Channel() != d.Channel {
		return d, sourceError("descriptor-identity-mismatch", err)
	}
	if !validReleaseTarget(osName, arch) ||
		d.OS != osName || d.Arch != arch {
		return d, sourceError("descriptor-platform-mismatch", nil)
	}
	if !validDigest(d.ManifestSHA256) || !validDigest(d.ZIPHash) || d.ZIPSize < 1 || d.ZIPSize > MaxArchiveBytes || d.ZIPKey != "tenetora-"+d.Version+"-"+d.OS+"-"+d.Arch+".zip" {
		return d, sourceError("descriptor-artifact-invalid", nil)
	}
	return d, nil
}

func validReleaseTarget(osName, arch string) bool {
	return (osName == "darwin" || osName == "linux" || osName == "windows") && (arch == "amd64" || arch == "arm64")
}

// ResolveRelease performs only bounded metadata selection. The callback is a
// trusted caller transport dependency; production CLI supplies DownloadMetadata.
// No JSON flag/environment value can replace that transport or TLS policy.
func ResolveRelease(ctx context.Context, o SourceOptions, get func(context.Context, string, int64) ([]byte, error)) (ResolvedRelease, error) {
	return ResolveReleaseTarget(ctx, o, runtime.GOOS, runtime.GOARCH, get)
}

// ResolveReservedRelease reacquires an immutable release bound by the local
// upgrade journal. A rolling channel pointer can change during recovery.
func ResolveReservedRelease(ctx context.Context, o SourceOptions, version, manifestSHA256 string, get func(context.Context, string, int64) ([]byte, error)) (ResolvedRelease, error) {
	if _, err := ParseNativeVersion(version); err != nil || !validDigest(manifestSHA256) {
		return ResolvedRelease{}, sourceError("reserved-release-invalid", err)
	}
	o.reservedVersion, o.reservedManifest = version, manifestSHA256
	return ResolveRelease(ctx, o, get)
}

// ResolveReleaseTarget supports read-only verification of other build targets.
func ResolveReleaseTarget(ctx context.Context, o SourceOptions, osName, arch string, get func(context.Context, string, int64) ([]byte, error)) (ResolvedRelease, error) {
	if !validReleaseTarget(osName, arch) {
		return ResolvedRelease{}, sourceError("descriptor-platform-mismatch", nil)
	}
	kind, base, manifest, archive, requested, explicit, err := configureSource(o)
	if err != nil {
		return ResolvedRelease{}, err
	}
	if get == nil {
		return ResolvedRelease{}, sourceError("metadata-transport-missing", nil)
	}
	effective := requested
	fallback := false
	globalVersion := ""
	if o.reservedVersion != "" {
		version, _ := ParseNativeVersion(o.reservedVersion)
		effective = version.Channel()
		if explicit && requested != effective {
			return ResolvedRelease{}, sourceError("reserved-release-channel-mismatch", nil)
		}
		if kind != "direct-pair" {
			manifest, err = descriptorURL(base, effective, o.reservedVersion, osName, arch)
			if err != nil {
				return ResolvedRelease{}, err
			}
		}
	} else if kind != "direct-pair" {
		pointer, e := objectURL(base, effective+"/latest.json")
		if e != nil {
			return ResolvedRelease{}, e
		}
		raw, e := get(ctx, pointer, MaxReleaseMetadataBytes)
		if e != nil {
			var dl *DownloadError
			absent := errors.As(e, &dl) && dl.Code == "http-status" && (dl.HTTPStatus == 404 || dl.HTTPStatus == 410)
			if requested == "preview" && absent && !explicit {
				effective = "stable"
				fallback = true
				pointer, e = objectURL(base, effective+"/latest.json")
				if e != nil {
					return ResolvedRelease{}, e
				}
				raw, e = get(ctx, pointer, MaxReleaseMetadataBytes)
			} else if requested == "preview" && absent {
				return ResolvedRelease{}, sourceError("preview-unavailable", e)
			}
		}
		if e != nil {
			return ResolvedRelease{}, sourceError("global-channel-download", e)
		}
		global, e := parseChannel(raw, effective)
		if e != nil {
			return ResolvedRelease{}, e
		}
		globalVersion = global.Version
		manifest, e = descriptorURL(base, effective, global.Version, osName, arch)
		if e != nil {
			return ResolvedRelease{}, e
		}
	}
	raw, err := get(ctx, manifest, MaxReleaseMetadataBytes)
	if err != nil {
		return ResolvedRelease{}, sourceError("platform-descriptor-download", err)
	}
	d, err := ParseReleaseDescriptorTarget(raw, effective, osName, arch)
	if err != nil {
		return ResolvedRelease{}, err
	}
	if globalVersion != "" && d.Version != globalVersion {
		return ResolvedRelease{}, sourceError("global-platform-version-mismatch", nil)
	}
	if o.reservedVersion != "" && (d.Version != o.reservedVersion || d.ManifestSHA256 != o.reservedManifest) {
		return ResolvedRelease{}, sourceError("reserved-release-descriptor-mismatch", nil)
	}
	if archive == "" {
		u, e := downloadURL(manifest)
		if e != nil {
			return ResolvedRelease{}, e
		}
		archive = u.ResolveReference(&url.URL{Path: d.ZIPKey}).String()
	}
	comparison := "not-requested"
	same := false
	if o.CurrentVersion != "" {
		cmp, e := CompareNativeVersions(d.Version, o.CurrentVersion)
		if e != nil {
			// An actual developer identity is not a released preview and cannot
			// authorize an already-current shortcut or a downgrade decision.
			if strings.HasSuffix(o.CurrentVersion, "-go-dev") {
				comparison = "unreleased-current"
			} else {
				return ResolvedRelease{}, sourceError("current-version-invalid", e)
			}
		} else {
			if cmp < 0 {
				return ResolvedRelease{}, sourceError("release-older-than-current", nil)
			}
			if cmp == 0 {
				comparison = "same-version"
				same = o.CurrentVersion == d.Version && validDigest(o.CurrentManifestSHA256) && o.CurrentManifestSHA256 == d.ManifestSHA256
			} else {
				comparison = "newer"
			}
		}
	}
	facts := SelectionFacts{SourceKind: kind, RequestedChannel: requested, EffectiveChannel: effective, ChannelExplicit: explicit, PreviewFallback: fallback, Version: d.Version, OS: d.OS, Arch: d.Arch, VersionComparison: comparison, AlreadyCurrent: same, RemoteResolution: true}
	return ResolvedRelease{raw: append([]byte(nil), raw...), descriptor: d, facts: facts, zipURL: archive}, nil
}

// VerifyReleaseBytes is the single descriptor/ZIP binding for remote selection
// and prepared offline inputs. Caller-selected metadata is not remote trust.
func VerifyReleaseBytes(ctx context.Context, descriptorRaw, archiveRaw []byte, channel string) (*LocalArchive, ReleaseDescriptor, error) {
	d, err := ParseReleaseDescriptor(descriptorRaw, channel)
	if err != nil {
		return nil, d, err
	}
	if err := checkArchiveTransport(ctx, d, archiveRaw); err != nil {
		return nil, d, err
	}
	a, err := OpenZIPBytes(ctx, archiveRaw, d.ManifestSHA256)
	if err != nil {
		return nil, d, err
	}
	if a.Version() != d.Version {
		closeErr := a.Close()
		return nil, d, errors.Join(sourceError("descriptor-inner-version-mismatch", nil), closeErr)
	}
	return a, d, nil
}

func checkArchiveTransport(ctx context.Context, d ReleaseDescriptor, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if int64(len(raw)) != d.ZIPSize {
		return sourceError("zip-digest-or-size-mismatch", nil)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != d.ZIPHash {
		return sourceError("zip-digest-or-size-mismatch", nil)
	}
	return nil
}

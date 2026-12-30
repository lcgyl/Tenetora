package nativeinstall

import (
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Launcher is a comparable value. It describes one fixed activation relation,
// never arbitrary commands or arguments. V2 readers currently support only the
// original POSIX symlink and a Windows copy-exe matching the manifest binary.
type Launcher struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Target string `json:"target"`
	SHA256 string `json:"sha256"`
	Mode   int    `json:"mode"`
}

type receiptV1Wire struct {
	Format          string `json:"format"`
	HomeFingerprint string `json:"home_fingerprint"`
	ManifestSHA256  string `json:"manifest_sha256"`
	ReleaseID       string `json:"release_id"`
}
type receiptV2Wire struct {
	Format          string          `json:"format"`
	HomeFingerprint string          `json:"home_fingerprint"`
	ManifestSHA256  string          `json:"manifest_sha256"`
	ReleaseID       string          `json:"release_id"`
	Launcher        json.RawMessage `json:"launcher"`
}

// DecodeReceipt fixes versioned exact wire shapes. It preserves the original
// four-field v1 schema and never interprets unknown versions as legacy v1.
// Parsing alone grants no home, resource, execution or replacement authority.
func DecodeReceipt(raw []byte) (Receipt, error) {
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return Receipt{}, err
	}
	var format string
	if json.Unmarshal(fields["format"], &format) != nil {
		return Receipt{}, errors.New("native receipt requires an exact format")
	}
	switch format {
	case ReceiptFormatV3:
		return decodeReceiptV3(raw)
	case ReceiptFormat:
		var wire receiptV1Wire
		if err := strictjson.DecodeFields(raw, &wire, "format", "home_fingerprint", "manifest_sha256", "release_id"); err != nil {
			return Receipt{}, err
		}
		return Receipt{Format: wire.Format, HomeFingerprint: wire.HomeFingerprint, ManifestSHA256: wire.ManifestSHA256, ReleaseID: wire.ReleaseID}, nil
	case ReceiptFormatV2:
		var wire receiptV2Wire
		if err := strictjson.DecodeFields(raw, &wire, "format", "home_fingerprint", "manifest_sha256", "release_id", "launcher"); err != nil {
			return Receipt{}, err
		}
		var launcher Launcher
		if err := strictjson.DecodeFields(wire.Launcher, &launcher, "kind", "path", "target", "sha256", "mode"); err != nil {
			return Receipt{}, err
		}
		if launcher.Kind == "" || launcher.Path == "" || launcher.Target == "" || !digestPattern.MatchString(launcher.SHA256) || launcher.Mode <= 0 || launcher.Mode > 0777 {
			return Receipt{}, errors.New("native v2 launcher fields are invalid")
		}
		if !digestPattern.MatchString(wire.HomeFingerprint) || !validReleaseID(wire.ReleaseID, wire.ManifestSHA256) {
			return Receipt{}, errors.New("native v2 source identity is invalid")
		}
		return Receipt{Format: wire.Format, HomeFingerprint: wire.HomeFingerprint, ManifestSHA256: wire.ManifestSHA256, ReleaseID: wire.ReleaseID, Launcher: launcher}, nil
	default:
		return Receipt{}, errors.New("native receipt format is unsupported")
	}
}

// MarshalJSON keeps the existing v1 writer's exact four-field bytes contract.
// A value struct plus omitempty alone would emit launcher:{} and invalidate v1.
func (r Receipt) MarshalJSON() ([]byte, error) {
	if r.Format == ReceiptFormatV3 {
		return marshalReceiptV3(r)
	}
	if r.Format == ReceiptFormat {
		if r.Launcher != (Launcher{}) {
			return nil, errors.New("v1 native receipt cannot contain a v2 launcher")
		}
		return json.Marshal(receiptV1Wire{r.Format, r.HomeFingerprint, r.ManifestSHA256, r.ReleaseID})
	}
	if r.Format != ReceiptFormatV2 {
		return nil, errors.New("native receipt format is unsupported")
	}
	launcher, err := json.Marshal(r.Launcher)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(receiptV2Wire{r.Format, r.HomeFingerprint, r.ManifestSHA256, r.ReleaseID, launcher})
	if err != nil {
		return nil, err
	}
	if _, err := DecodeReceipt(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// VerifyLauncherRelation derives a fixed native entry relation from an already
// validated Bundle and the matching home-bound receipt. It performs no I/O and
// does not make a receipt's arbitrary hash/command into executable authority.
// Filesystem kind, metadata, content, owner and current-home checks remain the
// reader's responsibility. Unknown wrapper kinds are explicitly unsupported.
func VerifyLauncherRelation(bundle Bundle, receipt Receipt) (Launcher, error) {
	if receipt.ManifestSHA256 != bundle.ManifestSHA256 || receipt.ReleaseID != releaseID(bundle) {
		return Launcher{}, errors.New("launcher source differs from its verified native bundle")
	}
	expected := Launcher{Kind: "symlink", Path: "bin/tenetora", Target: launcherTarget(receipt.ReleaseID), SHA256: bundle.BinaryFile.SHA256, Mode: 0700}
	if bundle.Manifest.OS == "windows" {
		expected = Launcher{Kind: "copy-exe", Path: "bin/tenetora.exe", Target: "releases/" + receipt.ReleaseID + "/bin/tenetora.exe", SHA256: bundle.BinaryFile.SHA256, Mode: 0700}
	}
	if receipt.Format == ReceiptFormat {
		if bundle.Manifest.OS == "windows" {
			return Launcher{}, errors.New("v1 receipt does not define a Windows native launcher relation")
		}
		if receipt.Launcher != (Launcher{}) {
			return Launcher{}, errors.New("v1 receipt contains unexpected launcher metadata")
		}
		return expected, nil
	}
	if receipt.Format == ReceiptFormatV3 {
		if receipt.Activation == StoreActivationPOSIX && bundle.Manifest.OS != "windows" {
			expected.Target = "../current/bin/tenetora"
			return expected, nil
		}
		if receipt.Activation == StoreActivationWindowsCurrent && bundle.Manifest.OS == "windows" {
			expected.Kind = "junction-directory"
			expected.Target = "current/bin/tenetora.exe"
			return expected, nil
		}
		if receipt.Activation == StoreActivationWindows && bundle.Manifest.OS == "windows" {
			return expected, nil
		}
		return Launcher{}, errors.New("native store activation differs from platform")
	}
	if receipt.Format != ReceiptFormatV2 {
		return Launcher{}, errors.New("native launcher receipt version is unsupported")
	}
	if receipt.Launcher.Kind == "cmd-wrapper" {
		return Launcher{}, errors.New("native command wrapper launcher contract is not implemented")
	}
	if receipt.Launcher != expected {
		return Launcher{}, errors.New("native launcher relation differs from the fixed bundle-derived contract")
	}
	return expected, nil
}

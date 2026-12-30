package nativeinstall

import (
	"encoding/json"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// This pure adapter consumes an already verified, sealed Bundle. It is not an
// alternative to Verify/VerifySealed and supplies no execution authority.
func windowsRuntimeImage(bundle Bundle, homeFingerprint string) (safeio.PrivateRuntimeImage, error) {
	if bundle.Manifest.OS != "windows" || !digestPattern.MatchString(homeFingerprint) ||
		!validReleaseID(releaseID(bundle), bundle.ManifestSHA256) || digest(bundle.ManifestBytes) != bundle.ManifestSHA256 ||
		digest(bundle.Binary) != bundle.BinaryFile.SHA256 || int64(len(bundle.Binary)) != bundle.BinaryFile.Size || bundle.BinaryFile.Mode != 0700 {
		return safeio.PrivateRuntimeImage{}, errors.New("Windows runtime image requires a matching sealed bundle and home identity")
	}
	receipt := Receipt{Format: ReceiptFormatV2, HomeFingerprint: homeFingerprint, ManifestSHA256: bundle.ManifestSHA256, ReleaseID: releaseID(bundle),
		Launcher: Launcher{Kind: "copy-exe", Path: "bin/tenetora.exe", Target: "releases/" + releaseID(bundle) + "/bin/tenetora.exe", SHA256: bundle.BinaryFile.SHA256, Mode: 0700}}
	if _, err := VerifyLauncherRelation(bundle, receipt); err != nil {
		return safeio.PrivateRuntimeImage{}, err
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return safeio.PrivateRuntimeImage{}, err
	}
	return safeio.PrivateRuntimeImage{ReleaseID: receipt.ReleaseID, Binary: bundle.Binary, Manifest: bundle.ManifestBytes, Receipt: raw}, nil
}

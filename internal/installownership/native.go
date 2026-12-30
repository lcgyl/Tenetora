package installownership

import (
	"bytes"
	"debug/pe"
	"errors"
	"fmt"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"runtime"
	"strings"

	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

var releaseVersion = lazypattern.New(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`)

func safeReleaseID(id, sha string) bool {
	if len(sha) != 64 || len(id) <= 65 || len(id) > 220 || !strings.HasSuffix(id, "-"+sha) {
		return false
	}
	for _, ch := range sha {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	for _, ch := range id {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '.' || ch == '-') {
			return false
		}
	}
	return releaseVersion.MatchString(id[:len(id)-65])
}

func decodeReceipt(raw []byte) (nativeinstall.Receipt, error) {
	return nativeinstall.DecodeReceipt(raw)
}

func (i *inspection) selectRelease() {
	raw, err := i.store.ReadFile(nativeinstall.ReceiptPath, strictjson.MaxBytes)
	if err != nil {
		return
	}
	receipt, err := decodeReceipt(raw)
	if err == nil && receipt.Format == nativeinstall.ReceiptFormatV3 {
		i.storeV3 = true
		i.witness.limit = 24
		receipt, err = nativeinstall.ResolveStoreReceipt(i.ctx, i.store.Path(), receipt)
	}
	if err == nil && safeReleaseID(receipt.ReleaseID, receipt.ManifestSHA256) {
		i.release = receipt.ReleaseID
	}
}

func (i *inspection) fail(path, ownership, code, message string) {
	res := i.resources[path]
	if res == nil {
		res = &Resource{Path: path, Role: role(path), Kind: "missing"}
		i.resources[path] = res
	}
	if res.Ownership != Redirected {
		res.Ownership = ownership
	}
	res.Reason, res.BackupEligible, res.ReplaceEligible = message, false, false
	i.diagnose(path, code, message)
}

func (i *inspection) inspectNative() error {
	if err := i.ctx.Err(); err != nil {
		return err
	}
	// Shell and batch text is inspected only as a known execution candidate.
	// Markers are a diagnostic hint and never make a wrapper replaceable.
	for _, path := range []string{"bin/tenetora", "bin/tenetora.cmd", "bin/agent-harness", "bin/agent-harness.cmd"} {
		res := i.resources[path]
		if res == nil || res.Kind != "file" || res.Size > 64*1024 {
			continue
		}
		raw, err := i.read(path, 64*1024)
		if err != nil {
			continue
		}
		if bytes.Contains(raw, []byte("runtime/python")) || bytes.Contains(raw, []byte("tenetora.cli")) || bytes.Contains(raw, []byte("agent_harness.cli")) {
			i.legacy = true
			res.Ownership, res.Role, res.Reason = LegacyUnverified, "legacy-launcher", "legacy wrapper marker is not ownership or execution authority; preserve until explicit reinstallation"
		}
	}
	if i.resources[nativeinstall.ReceiptPath] == nil {
		return nil
	}
	raw, err := i.read(nativeinstall.ReceiptPath, strictjson.MaxBytes)
	if err != nil {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "receipt-unreadable", "native receipt is unreadable or redirected; resources are preserved")
		return nil
	}
	receipt, err := decodeReceipt(raw)
	if err != nil {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "receipt-invalid", "native receipt is incomplete, has unknown fields or invalid JSON")
		return nil
	}
	if _, pendingErr := i.store.EntryKind(nativeinstall.StoreTransactionPath); pendingErr == nil {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "native-store-pending", nativeinstall.ErrStorePending.Error())
		return nil
	} else if !errors.Is(pendingErr, fs.ErrNotExist) {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "native-store-control-unreadable", pendingErr.Error())
		return nil
	}
	if receipt.Format == nativeinstall.ReceiptFormatV3 {
		i.storeV3 = true
		i.witness.limit = 24
		if receipt.HomeFingerprint != i.store.Fingerprint() {
			i.fail(nativeinstall.ReceiptPath, ForeignHome, "receipt-foreign-home", "native receipt belongs to another home; copying bytes does not transfer ownership")
			return nil
		}
		resolved, storeErr := nativeinstall.ResolveStoreReceipt(i.ctx, i.store.Path(), receipt)
		if storeErr != nil {
			i.fail(nativeinstall.ReceiptPath, Incomplete, "native-store-pending-or-invalid", storeErr.Error())
			return nil
		}
		receipt = resolved
	}
	if receipt.Format != nativeinstall.ReceiptFormat && receipt.Format != nativeinstall.ReceiptFormatV2 && receipt.Format != nativeinstall.ReceiptFormatV3 {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "receipt-format-unsupported", "native receipt format is unknown; no ownership is inferred")
		return nil
	}
	if receipt.HomeFingerprint != i.store.Fingerprint() {
		i.fail(nativeinstall.ReceiptPath, ForeignHome, "receipt-foreign-home", "native receipt belongs to another home; copying bytes does not transfer ownership")
		return nil
	}
	if !safeReleaseID(receipt.ReleaseID, receipt.ManifestSHA256) || i.release != receipt.ReleaseID {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "receipt-locator-invalid", "native release locator is unsafe or changed")
		return nil
	}
	base := "releases/" + receipt.ReleaseID
	manifestPath := base + "/manifest.json"
	manifestRaw, err := i.read(manifestPath, strictjson.MaxBytes)
	if err != nil {
		i.fail(manifestPath, Incomplete, "manifest-unreadable", "native source manifest is missing, redirected or unreadable")
		return nil
	}
	if hash(manifestRaw) != receipt.ManifestSHA256 {
		i.fail(manifestPath, Modified, "manifest-digest-mismatch", "native source manifest differs from its home-bound receipt")
		return nil
	}
	var manifest nativeinstall.Manifest
	if err := strictjson.DecodeFields(manifestRaw, &manifest, "format", "version", "os", "arch", "source_sha256", "platform_resource_sha256", "files"); err != nil || manifest.Format != nativeinstall.BundleFormat || manifest.Version+"-"+receipt.ManifestSHA256 != receipt.ReleaseID {
		i.fail(manifestPath, Incomplete, "manifest-invalid", "source manifest format, fields or version differ from the receipt")
		return nil
	}
	identity := &Identity{Version: manifest.Version, ReleaseID: receipt.ReleaseID, OS: manifest.OS, Arch: manifest.Arch, ManifestSHA256: receipt.ManifestSHA256, SourceSHA256: manifest.SourceSHA256, PlatformResourceSHA256: manifest.PlatformResourceSHA256, CurrentPlatform: manifest.OS == runtime.GOOS && manifest.Arch == runtime.GOARCH}
	i.report.Identity = identity
	name := "bin/tenetora"
	if manifest.OS == "windows" {
		name += ".exe"
	}
	var file nativeinstall.File
	if len(manifest.Files) != 1 || manifest.Files[name] == nil || strictjson.DecodeFields(manifest.Files[name], &file, "sha256", "size", "mode") != nil || file.Size <= 0 || file.Size > 64*1024*1024 || file.Mode != 0700 {
		i.fail(manifestPath, Incomplete, "manifest-inventory-invalid", "native source inventory must contain one explicit bounded native executable")
		return nil
	}
	binaryPath := base + "/" + name
	binary, err := i.read(binaryPath, 64*1024*1024)
	if err != nil {
		i.fail(binaryPath, Incomplete, "binary-unreadable", "native executable is missing, redirected or unreadable")
		return nil
	}
	if int64(len(binary)) != file.Size || i.resources[binaryPath].SHA256 != file.SHA256 {
		i.fail(binaryPath, Modified, "binary-digest-mismatch", "native executable differs from its source manifest")
		return nil
	}
	if !i.exactSourceInventory(base, name) {
		i.fail(manifestPath, Incomplete, "source-inventory-incomplete", "source contains missing, extra, redirected or opaque entries outside its exact native inventory")
		return nil
	}
	if !identity.CurrentPlatform {
		// The current native verifier intentionally selects the current platform.
		// A declared Windows PE may still be identified without running it; that
		// static source identity is not current-platform ownership authority.
		if manifest.OS == "windows" && validHash(manifest.SourceSHA256) && validHash(manifest.PlatformResourceSHA256) {
			if err := verifyPE(binary, manifest.Arch); err != nil {
				i.fail(binaryPath, Modified, "pe-source-format-mismatch", "PE executable format or architecture differs from the declared source identity")
			} else {
				identity.SourceVerified = true
				for _, path := range []string{manifestPath, binaryPath} {
					res := i.resources[path]
					res.Ownership, res.Reason = SourceVerifiedUnclaimed, "PE source identity verifies statically; target platform and launcher ownership are not current-layout authority"
				}
				i.inspectForeignNativeLauncher(receipt, nativeinstall.Bundle{Manifest: manifest, ManifestSHA256: receipt.ManifestSHA256, BinaryFile: file})
			}
		}
		i.diagnose(binaryPath, "platform-not-current", "source targets another OS or architecture; no Python dependency is inferred and no replacement is authorized")
		return nil
	}
	verifiedManifest, verifiedFile, err := nativeinstall.VerifySealedMetadata(manifestRaw, binary, receipt.ManifestSHA256)
	if err != nil {
		i.fail(binaryPath, Modified, "native-source-verification-failed", "native source shape, executable format or architecture failed verification")
		return nil
	}
	bundle := nativeinstall.Bundle{Manifest: verifiedManifest, ManifestSHA256: receipt.ManifestSHA256, BinaryFile: verifiedFile}
	identity.SourceVerified = true
	launcher, err := nativeinstall.VerifyLauncherRelation(bundle, receipt)
	if err != nil {
		i.fail(nativeinstall.ReceiptPath, Incomplete, "launcher-contract-invalid", err.Error())
		return nil
	}
	if receipt.Format == nativeinstall.ReceiptFormatV3 {
		selected, storeErr := nativeinstall.SelectStore(i.ctx, i.store.Path())
		if storeErr != nil {
			i.fail(nativeinstall.ReceiptPath, Incomplete, "native-store-pending-or-invalid", storeErr.Error())
			return nil
		}
		if selected.Receipt.ReleaseID != receipt.ReleaseID || selected.Receipt.ManifestSHA256 != receipt.ManifestSHA256 {
			_ = selected.Close()
			return ErrChanged
		}
		// This report keeps the verified store handles for Revalidate. The
		// executable bytes are no longer needed after selection, and a machine
		// transaction can keep one ownership report per installation surface.
		selected.Bundle.Binary = nil
		i.storeSelection = selected
	}
	if runtime.GOOS == "windows" && receipt.Format == nativeinstall.ReceiptFormatV3 && receipt.Activation == nativeinstall.StoreActivationWindowsCurrent {
		return i.inspectCurrentDirectoryStore(base, manifestPath, binaryPath)
	}
	if runtime.GOOS == "windows" {
		// Static source and copy-exe relationship can verify without claiming
		// the missing native ACL/retained-owner replacement authority.
		for _, path := range []string{manifestPath, binaryPath} {
			res := i.resources[path]
			res.Ownership, res.Reason = SourceVerifiedUnclaimed, "native PE source verifies; Windows owner/DACL and retained-input checks must independently succeed"
		}
		i.inspectForeignNativeLauncher(receipt, bundle)
		if item := i.resources[launcher.Path]; item == nil || item.Ownership != SourceVerifiedUnclaimed {
			return nil
		}
	}
	lineageSafe := true
	for _, path := range []string{".", "bin", "releases", base, base + "/bin"} {
		res := i.resources[path]
		if res == nil || res.Kind != "directory" || !i.nativeOwned(path, 0700) {
			lineageSafe = false
			i.diagnose(path, "execution-directory-unsafe", "execution directory is missing, redirected or no longer private")
		}
	}
	if !lineageSafe {
		for _, path := range []string{nativeinstall.ReceiptPath, manifestPath, binaryPath} {
			res := i.resources[path]
			res.Ownership, res.Reason = SourceVerifiedUnclaimed, "source bytes verify but unsafe execution-directory permissions prevent replacement eligibility"
		}
		return nil
	}
	for _, path := range []string{nativeinstall.ReceiptPath, manifestPath, binaryPath} {
		mode := uint32(0600)
		if path == binaryPath {
			mode = 0700
		}
		i.own(path, mode, "home-bound receipt and exact native source inventory verify")
	}
	launch := i.resources[launcher.Path]
	launcherValid := launch != nil
	if runtime.GOOS == "windows" {
		launcherValid = launcherValid && launch.Kind == "file" && i.nativeOwned(launcher.Path, 0700)
	} else {
		launcherValid = launcherValid && launch.Kind == "link" && launch.LinkTarget == launcher.Target && ownedByCurrentUser(i.infos[launcher.Path])
	}
	if !launcherValid {
		i.fail(launcher.Path, Modified, "launcher-relation-invalid", "launcher does not have the exact home-relative relation and owner from the native installation contract")
	} else {
		launch.Ownership, launch.Reason, launch.BackupEligible, launch.ReplaceEligible = OwnedNative, "exact receipt-bound native launcher relation verifies", true, true
	}
	valid := true
	for _, path := range []string{nativeinstall.ReceiptPath, manifestPath, binaryPath, launcher.Path} {
		valid = valid && i.resources[path].Ownership == OwnedNative
	}
	if receipt.Format == nativeinstall.ReceiptFormatV3 {
		for name, target := range map[string]string{"current": "releases/" + receipt.ReleaseID, "source": "current"} {
			res := i.resources[name]
			ok := res != nil
			if runtime.GOOS == "windows" {
				ok = ok && res.Kind == "file" && i.nativeOwned(name, 0600)
				if ok {
					raw, err := i.read(name, strictjson.MaxBytes)
					p, e := nativeinstall.DecodeStoreCurrent(raw)
					ok = err == nil && e == nil && p.ReleaseID == receipt.ReleaseID && p.ManifestSHA256 == receipt.ManifestSHA256
				}
			} else {
				ok = ok && res.Kind == "link" && res.LinkTarget == target && ownedByCurrentUser(i.infos[name])
			}
			if ok {
				res.Ownership = OwnedNative
				res.Role = "native-store-pointer"
				res.Reason = "exact v3 current source relation verifies"
				res.BackupEligible = true
				res.ReplaceEligible = true
			} else {
				i.fail(name, Modified, "native-store-pointer-invalid", "native store pointer differs from its complete source relation")
			}
			valid = valid && ok
		}
	}
	if i.storeSelection != nil {
		for name, target := range i.storeSelection.Links {
			res := i.resources[name]
			if res == nil || res.Kind != "link" || res.LinkTarget != target || !ownedByCurrentUser(i.infos[name]) {
				i.fail(name, Modified, "native-store-proof-link-changed", "retained store proof link differs from its selected inode relation")
				valid = false
				continue
			}
			res.Ownership = OwnedNative
			res.Role = "native-store-proof-link"
			res.Reason = "exact retained native store proof inode and target verify"
			res.BackupEligible = true
			res.ReplaceEligible = true
		}
	}
	i.report.RuntimeResourcesVerified = valid
	return i.ctx.Err()
}

func (i *inspection) exactSourceInventory(base, binary string) bool {
	expected := map[string]string{base: "directory", base + "/bin": "directory", base + "/manifest.json": "file", base + "/" + binary: "file"}
	seen := 0
	for path, res := range i.resources {
		if path != base && !strings.HasPrefix(path, base+"/") {
			continue
		}
		kind, ok := expected[path]
		if !ok || res.Kind != kind || res.Ownership == Redirected || res.Opaque {
			return false
		}
		seen++
	}
	return seen == len(expected)
}

func (i *inspection) own(path string, mode uint32, reason string) {
	res := i.resources[path]
	if res == nil || res.Kind != "file" || !i.nativeOwned(path, mode) {
		i.fail(path, Modified, "managed-resource-mode-invalid", fmt.Sprintf("managed file kind or private mode differs from the native contract (%#o)", mode))
		return
	}
	res.Ownership, res.Reason, res.BackupEligible, res.ReplaceEligible = OwnedNative, reason, true, true
}

func (i *inspection) inspectForeignNativeLauncher(receipt nativeinstall.Receipt, bundle nativeinstall.Bundle) {
	launcher, err := nativeinstall.VerifyLauncherRelation(bundle, receipt)
	if err != nil {
		i.diagnose(nativeinstall.ReceiptPath, "launcher-contract-unavailable", err.Error())
		return
	}
	res := i.resources[launcher.Path]
	if res == nil || res.Kind != "file" || res.Ownership == Redirected {
		i.fail(launcher.Path, Incomplete, "copy-exe-unreadable", "declared executable copy is missing, redirected or not an ordinary file")
		return
	}
	raw, err := i.read(launcher.Path, 64*1024*1024)
	if err != nil || int64(len(raw)) != bundle.BinaryFile.Size || hash(raw) != bundle.BinaryFile.SHA256 {
		i.fail(launcher.Path, Modified, "copy-exe-content-mismatch", "executable copy differs from the verified source binary; receipt hash cannot substitute its content")
		return
	}
	if err := verifyPE(raw, bundle.Manifest.Arch); err != nil {
		i.fail(launcher.Path, Modified, "copy-exe-format-mismatch", "executable copy has an incompatible PE format or architecture")
		return
	}
	res.Ownership, res.Reason = SourceVerifiedUnclaimed, "fixed native copy-exe bytes and source relationship verify statically; current platform/owner/ACL authority remains unavailable"
}

func validHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, ch := range s {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func verifyPE(raw []byte, arch string) error {
	if arch != "amd64" && arch != "arm64" {
		return errors.New("unsupported PE architecture")
	}
	file, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer file.Close()
	machine := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
	if arch == "arm64" {
		machine = pe.IMAGE_FILE_MACHINE_ARM64
	}
	_, header64 := file.OptionalHeader.(*pe.OptionalHeader64)
	if file.Machine != machine || !header64 || file.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || file.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return errors.New("PE executable format or architecture mismatch")
	}
	return nil
}

// The directory-entry layout is authenticated by the retained native store
// selection. It grants ownership of these exact reparse objects, never of
// anything reached by following a directory entry.
func (i *inspection) inspectCurrentDirectoryStore(base, manifestPath, binaryPath string) error {
	if i.storeSelection == nil {
		return ErrChanged
	}
	if err := i.storeSelection.Check(i.ctx); err != nil {
		return err
	}
	for _, name := range []string{".", "releases", base, base + "/bin"} {
		item := i.resources[name]
		if item == nil || item.Kind != "directory" || !i.nativeOwned(name, 0700) {
			i.fail(name, Incomplete, "execution-directory-unsafe", "original native execution directory no longer verifies")
			return nil
		}
	}
	for _, name := range []string{nativeinstall.ReceiptPath, manifestPath, binaryPath} {
		mode := uint32(0600)
		if name == binaryPath {
			mode = 0700
		}
		i.own(name, mode, "home-bound source and retained current-directory store proof verify")
		if i.resources[name].Ownership != OwnedNative {
			return nil
		}
	}
	for _, name := range i.storeSelection.Regulars {
		// Nested state controls remain inside the deliberately opaque state
		// resource. Only observed root entries enter this ownership projection.
		if strings.Contains(name, "/") {
			continue
		}
		i.own(name, 0600, "exact retained native publication identity, bytes and private profile verify")
		if i.resources[name] == nil || i.resources[name].Ownership != OwnedNative {
			return nil
		}
	}
	for name, target := range i.storeSelection.Links {
		item := i.resources[name]
		if item == nil {
			i.fail(name, Incomplete, "native-store-proof-link-missing", "original native directory entry is missing")
			return nil
		}
		item.Kind = "link"
		item.LinkTarget = target
		item.Ownership = OwnedNative
		item.Role = "native-store-proof-link"
		if name == "bin" {
			item.Role = "launcher"
		}
		item.Reason = "exact retained native reparse identity, target, private profile and anchor verify"
		item.Opaque = false
		item.BackupEligible = true
		item.ReplaceEligible = true
	}
	for _, name := range []string{"bin", "source", "current"} {
		item := i.resources[name]
		if item == nil || item.Ownership != OwnedNative {
			return nil
		}
	}
	if err := i.storeSelection.Check(i.ctx); err != nil {
		return err
	}
	i.report.RuntimeResourcesVerified = true
	return i.ctx.Err()
}

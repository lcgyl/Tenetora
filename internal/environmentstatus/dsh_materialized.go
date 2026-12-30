package environmentstatus

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/lcgyl/tenetora/internal/dshintegration"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// inspectMaterializedDSH recognizes the new resource format only. It validates
// the complete bundle, without importing JS, installing packages, or treating
// matching bytes/profile selection as execution, approval, or file ownership.
func inspectMaterializedDSH(row *ToolInstall, fields map[string]json.RawMessage, options Options, current Runtime) bool {
	var metadata map[string]json.RawMessage
	if strictjson.Decode(fields["tenetora"], &metadata) != nil || stringField(metadata, "format") != dshintegration.Format {
		return false
	}
	row.MaximumCapability = "ACTIVE_PARTIAL"
	row.Source.Trusted = false
	row.Delegation.PlatformSupport, row.Delegation.SupportBasis, row.Delegation.DispatchLabel = "unknown", "host-dependent", "host-dependent"
	row.Delegation.Modes = []string{}
	row.State, row.RuntimeState = "unverified", "unverified"
	row.DegradedReason = "native-runtime-unverified"
	if current.Status != "verified" {
		return true
	}
	expected, err := dshintegration.ExpectedFiles(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256)
	if err != nil {
		row.DegradedReason = "dsh-native-resource-contract-unavailable"
		return true
	}
	files := map[string][]byte{}
	entries := 0
	err = filepath.WalkDir(row.Path, func(path string, entry fs.DirEntry, walkErr error) error {
		entries++
		if walkErr != nil {
			return walkErr
		}
		if entries > 256 || entry.Type()&fs.ModeSymlink != 0 {
			return errors.New("DSH bundle has an unsafe or unbounded entry")
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(row.Path, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		if dshCurrentPublicationAnchor(path, row.Path, expected) {
			return nil
		}
		if _, present := expected[name]; !present {
			return errors.New("DSH bundle has an undeclared file")
		}
		raw, err := readAbsolute(path, options.Homes.UserHome, 1024*1024)
		if err != nil {
			return err
		}
		files[name] = raw
		return nil
	})
	if err != nil || dshintegration.ValidateResources(options.Homes.RuntimeHome, current.Version, runtime.GOOS, current.ManifestSHA256, current.SourceSHA256, files) != nil {
		row.State, row.PluginState, row.DegradedReason = "stale", "stale", "dsh-native-resource-mismatch"
		return true
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := []string{row.Source.Fingerprint, current.ManifestSHA256, current.SourceSHA256}
	for _, name := range names {
		parts = append(parts, name, digest(files[name]))
	}
	row.Source.Canonical, row.Source.Fingerprint = true, sourceDigest(parts...)
	row.Skills, row.State, row.PackageFingerprint = skillPackage(filepath.Join(row.Path, "skills"), options.Homes.UserHome)
	row.RuntimeState, row.DegradedReason = "inactive", "dsh-bundle-not-selected"
	if row.RegistrationState == "profile-dependency" {
		row.State = "disabled"
	}
	if row.RegistrationState == "profile-bundle" || row.RegistrationState == "profile-patch" {
		row.ActivationState, row.RuntimeState = "enabled", "configured-partial"
		row.DegradedReason = "dsh-loader-invocation-unverified"
	}
	return true
}

// Current safeio receipt anchors are same-inode hard links beside declared
// resources. Recognizing that storage fact avoids mistaking private metadata
// for a second executable resource; it grants no installation ownership.
var dshIssuedPublicationAnchorName = lazypattern.New(`^\.tenetora-init-pub-[a-f0-9]{32}$`)

func dshCurrentPublicationAnchor(name, bundle string, expected map[string][]byte) (same bool) {
	if !dshIssuedPublicationAnchorName.MatchString(filepath.Base(name)) {
		return false
	}
	store, err := safeio.Open(filepath.Dir(name))
	if err != nil {
		return false
	}
	defer func() {
		if store.Close() != nil {
			same = false
		}
	}()
	ctx := context.Background()
	anchor, err := store.SelectMetadata(ctx, filepath.Base(name), safeio.MetadataObserve)
	if err != nil {
		return false
	}
	defer func() {
		if anchor.Close() != nil {
			same = false
		}
	}()
	facts, err := anchor.Facts()
	if err != nil || facts.Kind != "file" || facts.NativeID == "" {
		return false
	}
	for relative := range expected {
		candidate := filepath.Join(bundle, filepath.FromSlash(relative))
		if filepath.Dir(candidate) != filepath.Dir(name) {
			continue
		}
		resource, err := store.SelectMetadata(ctx, filepath.Base(candidate), safeio.MetadataObserve)
		if err != nil {
			continue
		}
		other, factErr := resource.Facts()
		matches := factErr == nil && other.Kind == "file" && facts.NativeID == other.NativeID && anchor.Check(ctx, store, filepath.Base(name)) == nil && resource.Check(ctx, store, filepath.Base(candidate)) == nil
		closeErr := resource.Close()
		if matches && closeErr == nil {
			return true
		}
	}
	return false
}

package installunit

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"

	"github.com/lcgyl/tenetora"
	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/installownership"
	"github.com/lcgyl/tenetora/internal/nativeinstall"
	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// VerifyMachineExecutingSource checks the executing file against the active
// source and its snapshot. Windows binds its retained file to the actual main
// image mapping; a public current alias never supplies execution identity.
func VerifyMachineExecutingSource(ctx context.Context, source installownership.Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !source.RuntimeResourcesVerified || source.Identity == nil || !source.Identity.CurrentPlatform || !source.SnapshotAvailable {
		return ErrConflict
	}
	want := ""
	for _, r := range source.Resources {
		if r.Role == "native-executable" {
			want = r.SHA256
		}
	}
	if !hashPattern.MatchString(want) {
		return ErrConflict
	}
	return verifyExecutingDigest(ctx, want)
}

func VerifyReservedUpgradeExecutable(ctx context.Context, beforeSHA, desiredSHA string) error {
	if !hashPattern.MatchString(beforeSHA) || !hashPattern.MatchString(desiredSHA) {
		return ErrConflict
	}
	return verifyReservedExecutingDigest(ctx, beforeSHA, desiredSHA)
}

// MachineUpgradeSource is the verified target source for the actively running
// Go worker. It is separate from the active runtime selected as the Before.
// Production writes also require the machine coordinator's original lease.
type MachineUpgradeSource struct {
	store    *safeio.Store
	root     *safeio.MetadataVersion
	manifest *safeio.InputVersion
	binary   *safeio.InputVersion
	file     string
	identity sourceIdentity
}

func SelectMachineUpgradeSource(ctx context.Context, directory, manifestSHA string) (*MachineUpgradeSource, error) {
	return selectMachineUpgradeSource(ctx, directory, manifestSHA, true)
}

func SelectMachineUpgradeBundle(ctx context.Context, directory, manifestSHA string) (*MachineUpgradeSource, error) {
	return selectMachineUpgradeSource(ctx, directory, manifestSHA, false)
}

func selectMachineUpgradeSource(ctx context.Context, directory, manifestSHA string, executing bool) (out *MachineUpgradeSource, returned error) {
	if !filepath.IsAbs(directory) || !hashPattern.MatchString(manifestSHA) {
		return nil, ErrConflict
	}
	store, err := safeio.OpenInput(directory)
	if err != nil {
		return nil, err
	}
	selection := &MachineUpgradeSource{store: store, file: "bin/tenetora"}
	if runtime.GOOS == "windows" {
		selection.file += ".exe"
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, selection.Close())
		}
	}()
	selection.root, err = store.SelectMetadata(ctx, ".", safeio.MetadataObserve)
	if err != nil {
		return nil, err
	}
	manifest, manifestInput, err := store.SelectInput(ctx, "manifest.json", strictjson.MaxBytes, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	selection.manifest = manifestInput
	binary, binaryInput, err := store.SelectInput(ctx, selection.file, 64*1024*1024, safeio.InputAuthored)
	if err != nil {
		return nil, err
	}
	selection.binary = binaryInput
	verifiedManifest, binaryFile, err := nativeinstall.VerifySealedMetadata(manifest, binary, manifestSHA)
	if err != nil {
		return nil, err
	}
	platform, _, err := tenetora.PlatformResource()
	if err != nil || executing && (verifiedManifest.Version != buildinfo.Version || verifiedManifest.PlatformResourceSHA256 != platform) {
		return nil, errors.Join(ErrConflict, err)
	}
	if executing {
		if err := verifyExecutingDigest(ctx, binaryFile.SHA256); err != nil {
			return nil, err
		}
	}
	selection.identity = sourceIdentity{Version: verifiedManifest.Version, ManifestSHA256: manifestSHA,
		SourceSHA256: verifiedManifest.SourceSHA256, BinarySHA256: binaryFile.SHA256}
	return selection, selection.Check(ctx)
}

func (s *MachineUpgradeSource) Check(ctx context.Context) error {
	if s == nil || s.store == nil {
		return ErrConflict
	}
	return errors.Join(s.root.CheckDirectory(ctx, s.store, "."), s.manifest.Check(ctx, s.store, "manifest.json"),
		s.binary.Check(ctx, s.store, s.file))
}

func (s *MachineUpgradeSource) verifyWorker(ctx context.Context) error {
	if err := s.Check(ctx); err != nil {
		return err
	}
	return verifyExecutingDigest(ctx, s.identity.BinarySHA256)
}

func verifyMachineExecutor(ctx context.Context, active installownership.Report, desired *MachineUpgradeSource) error {
	if desired == nil {
		return VerifyMachineExecutingSource(ctx, active)
	}
	if !active.RuntimeResourcesVerified || active.Identity == nil || !active.Identity.CurrentPlatform || !active.SnapshotAvailable {
		return ErrConflict
	}
	return desired.verifyWorker(ctx)
}

func machineDesiredIdentity(active installownership.Report, desired *MachineUpgradeSource) sourceIdentity {
	if desired != nil {
		return desired.identity
	}
	result := sourceIdentity{Version: active.Identity.Version, ManifestSHA256: active.Identity.ManifestSHA256, SourceSHA256: active.Identity.SourceSHA256}
	for _, file := range active.Resources {
		if file.Role == "native-executable" {
			result.BinarySHA256 = file.SHA256
		}
	}
	return result
}

func (s *MachineUpgradeSource) Close() (err error) {
	if s != nil && s.store != nil {
		err = errors.Join(s.root.Close(), s.manifest.Close(), s.binary.Close(), s.store.Close())
	}
	return err
}
